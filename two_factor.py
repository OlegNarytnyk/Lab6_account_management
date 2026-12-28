import hmac
import secrets
import time
from contextlib import closing

from flask import abort, flash, g, redirect, render_template, request, session, url_for

from login_security import ATTEMPT_LIMIT, locked_until, record_failure
from mail_delivery import send_email


LIFETIME = 300
RESEND_DELAY = 60
TITLES = {
    "login": "Підтвердження входу",
    "enable": "Увімкнення 2FA",
    "disable": "Вимкнення 2FA",
}


def init_two_factor(db):
    columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
    if "two_factor_enabled" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER NOT NULL DEFAULT 0")
    db.execute("""
        CREATE TABLE IF NOT EXISTS otp_challenges (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            session_version INTEGER NOT NULL,
            purpose TEXT NOT NULL,
            code_mac BLOB NOT NULL,
            sent_at INTEGER NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0,
            attempt_id INTEGER,
            UNIQUE(user_id, purpose)
        )
    """)


def code_mac(key, challenge_id, code):
    if isinstance(key, str):
        key = key.encode()
    return hmac.digest(key, f"{challenge_id}:{code}".encode(), "sha256")


def set_result(db, attempt_id, result):
    if attempt_id is not None:
        db.execute("UPDATE login_attempts SET result = ? WHERE id = ?", (result, attempt_id))


def reject_challenge(message):
    session.pop("otp_id", None)
    flash(message)
    return redirect(url_for("index"))


def check_code(db, row, key, code, now):
    challenge_id = row["challenge_id"]
    login = row["purpose"] == "login"
    if not hmac.compare_digest(row["code_mac"], code_mac(key, challenge_id, code)):
        db.execute("UPDATE otp_challenges SET failures = failures + 1 WHERE id = ?", (challenge_id,))
        limited = row["failures"] + 1 >= ATTEMPT_LIMIT
        if login:
            locked = record_failure(db, row["email"], now) > now
            set_result(db, row["attempt_id"], "limit" if locked else "otp_failed")
            limited = limited or locked
        if limited:
            return reject_challenge("Забагато спроб. Повторіть перевірку пізніше.")
        flash("Неправильний код. Спробуйте ще раз.")
        return redirect(url_for("verify_otp"))

    version = row["session_version"]
    if login:
        db.execute("DELETE FROM otp_challenges WHERE id = ?", (challenge_id,))
        set_result(db, row["attempt_id"], "success")
        db.execute("DELETE FROM login_failures WHERE email = ?", (row["email"],))
    else:
        version += 1
        db.execute(
            "UPDATE users SET two_factor_enabled = ?, session_version = ? WHERE id = ?",
            (row["purpose"] == "enable", version, row["id"]),
        )
        db.execute("DELETE FROM otp_challenges WHERE user_id = ?", (row["id"],))
    session.clear()
    session["user_id"] = row["id"]
    session["session_version"] = version
    if not login:
        flash("2FA увімкнено." if row["purpose"] == "enable" else "2FA вимкнено.", "success")
    return redirect(url_for("profile"))


def register_two_factor(app, connect):
    def start(user, purpose, attempt_id=None, *, resend=False):
        now = int(time.time())
        with closing(connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            active = db.execute(
                """SELECT 1 FROM users WHERE id = ? AND session_version = ? AND blocked = 0
                   AND activated_at IS NOT NULL AND two_factor_enabled = ?""",
                (user["id"], user["session_version"], purpose != "enable"),
            ).fetchone()
            if not active:
                return reject_challenge("Почніть перевірку знову.")
            old = db.execute(
                """SELECT * FROM otp_challenges
                   WHERE user_id = ? AND session_version = ? AND purpose = ? AND sent_at > ?""",
                (user["id"], user["session_version"], purpose, now - LIFETIME),
            ).fetchone()
            same_session = old and old["id"] == session.get("otp_id")
            if resend and not same_session:
                return redirect(url_for("index"))
            if old and (old["failures"] >= ATTEMPT_LIMIT or old["sent_at"] + RESEND_DELAY > now):
                if not resend:
                    set_result(db, attempt_id, "otp_error")
                wait = LIFETIME if old["failures"] >= ATTEMPT_LIMIT else RESEND_DELAY
                flash(f"Новий код можна запитати через {old['sent_at'] + wait - now} с.")
                return redirect(url_for("verify_otp" if same_session else "index"))

            challenge_id = secrets.token_hex(24)
            code = f"{secrets.randbelow(1_000_000):06d}"
            db.execute("DELETE FROM otp_challenges WHERE sent_at <= ?", (now - LIFETIME,))
            db.execute(
                """INSERT OR REPLACE INTO otp_challenges
                   (id, user_id, session_version, purpose, code_mac, sent_at, failures, attempt_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (challenge_id, user["id"], user["session_version"], purpose,
                 code_mac(app.secret_key, challenge_id, code), now, old["failures"] if old else 0, attempt_id),
            )

        try:
            send_email(
                app.config, user["email"], TITLES[purpose],
                f"{TITLES[purpose]}\n\nВаш одноразовий код: {code}\n\n"
                "Він діє 5 хвилин. Нікому не повідомляйте код. "
                "Якщо ви не запитували його, проігноруйте лист.",
            )
        except (OSError, ValueError) as error:
            with closing(connect()) as db, db:
                db.execute("DELETE FROM otp_challenges WHERE id = ?", (challenge_id,))
                set_result(db, attempt_id, "otp_error")
            app.logger.warning("2FA email failed (%s)", type(error).__name__)
            session.pop("otp_id", None)
            flash("Не вдалося надіслати код. Повторіть спробу пізніше.")
            return redirect(url_for("index"))

        session["otp_id"] = challenge_id
        if not app.config["SMTP_HOST"]:
            flash("Локальний режим. Лист із кодом збережено в instance/outbox.", "success")
        return redirect(url_for("verify_otp"))

    @app.post("/profile/2fa/<purpose>")
    def change_two_factor(purpose):
        if not g.user:
            return redirect(url_for("login"))
        if g.user["activated_at"] is None:
            flash("Спочатку підтвердьте електронну адресу.")
            return redirect(url_for("profile"))
        expected = "disable" if g.user["two_factor_enabled"] else "enable"
        if purpose != expected:
            abort(400)
        return start(g.user, purpose)

    @app.route("/2fa", methods=["GET", "POST"])
    def verify_otp():
        challenge_id = session.get("otp_id")
        if not challenge_id:
            return redirect(url_for("index"))
        with closing(connect()) as db, db:
            # Serialize the final checks, code consumption and account changes.
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT u.id, u.email, u.session_version, c.id AS challenge_id, c.purpose, c.attempt_id,
                          c.sent_at, c.failures, c.code_mac
                   FROM otp_challenges c JOIN users u ON u.id = c.user_id
                   WHERE c.id = ? AND u.session_version = c.session_version
                     AND u.blocked = 0 AND u.activated_at IS NOT NULL""",
                (challenge_id,),
            ).fetchone()
            if not row or (row["purpose"] != "login" and row["id"] != session.get("user_id")):
                return reject_challenge("Почніть перевірку знову.")

            now = int(time.time())
            purpose = row["purpose"]
            login = purpose == "login"
            if row["sent_at"] + LIFETIME <= now:
                set_result(db, row["attempt_id"], "otp_expired")
                db.execute("DELETE FROM otp_challenges WHERE id = ?", (challenge_id,))
                return reject_challenge("Термін дії коду минув. Почніть перевірку знову.")
            if row["failures"] >= ATTEMPT_LIMIT or (login and locked_until(db, row["email"]) > now):
                return reject_challenge("Забагато спроб. Повторіть перевірку пізніше.")
            if request.method == "GET":
                return render_template("otp.html", title=TITLES[purpose], login=login)
            if request.form.get("action") != "resend":
                code = request.form.get("code", "").strip()
                return check_code(db, row, app.secret_key, code, now)

        return start(row, purpose, row["attempt_id"], resend=True)

    return start
