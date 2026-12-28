import hashlib
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

from flask import flash, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash

from mail_delivery import send_email


LINK_MINUTES = 15
RESEND_SECONDS = 60


def init_password_reset(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS password_resets (
            user_id INTEGER PRIMARY KEY REFERENCES users(id),
            token_hash BLOB UNIQUE NOT NULL,
            issued_at INTEGER NOT NULL,
            session_version INTEGER NOT NULL
        )
    """)


def issue_reset(db, email):
    now = int(time.time())
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).digest()
    db.execute("DELETE FROM password_resets WHERE issued_at <= ?", (now - LINK_MINUTES * 60,))
    row = db.execute(
        """INSERT INTO password_resets (user_id, token_hash, issued_at, session_version)
           SELECT id, ?, ?, session_version FROM users WHERE email = ? AND blocked = 0
           ON CONFLICT(user_id) DO UPDATE SET token_hash = excluded.token_hash,
               issued_at = excluded.issued_at, session_version = excluded.session_version
           WHERE password_resets.issued_at <= ?
              OR password_resets.session_version != excluded.session_version
           RETURNING user_id""",
        (digest, now, email, now - RESEND_SECONDS),
    ).fetchone()
    return (token, digest) if row else None


def reset_account(db, digest):
    return db.execute(
        """SELECT u.id, u.email FROM users u JOIN password_resets r ON u.id = r.user_id
           WHERE r.token_hash = ? AND r.issued_at > ? AND u.blocked = 0
             AND u.session_version = r.session_version""",
        (digest, int(time.time()) - LINK_MINUTES * 60),
    ).fetchone()


def replace_password(db, digest, password):
    # Avoid expensive hashing for invalid links, then recheck under the write lock.
    if not reset_account(db, digest):
        return None
    password_hash = generate_password_hash(password, method="scrypt")
    db.execute("BEGIN IMMEDIATE")
    user = reset_account(db, digest)
    if not user:
        return None
    db.execute(
        "UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
        (password_hash, user["id"]),
    )
    db.execute("DELETE FROM password_resets WHERE user_id = ?", (user["id"],))
    db.execute("DELETE FROM otp_challenges WHERE user_id = ?", (user["id"],))
    return user["email"]


def register_password_reset(app, connect, password_errors):
    mail_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="recovery")

    def deliver(email, subject, body, digest=None):
        try:
            send_email(app.config, email, subject, body)
        except (OSError, ValueError) as error:
            if digest is not None:
                with closing(connect()) as db, db:
                    db.execute("DELETE FROM password_resets WHERE token_hash = ?", (digest,))
            app.logger.warning("Password recovery email failed (%s)", type(error).__name__)

    def notify(*args):
        # Keep SMTP round trips out of the public request's response time.
        if app.config["SMTP_HOST"]:
            mail_pool.submit(deliver, *args)
        else:
            deliver(*args)

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "GET":
            return render_template("forgot_password.html", minutes=LINK_MINUTES)
        email = request.form.get("email", "").strip().lower()
        with closing(connect()) as db, db:
            issued = issue_reset(db, email)
        if issued:
            token, digest = issued
            base = app.config["APP_BASE_URL"].rstrip("/")
            link = f"{base}{url_for('reset_password')}#{token}"
            notify(
                email, "Відновлення пароля",
                f"Щоб установити новий пароль, відкрийте посилання:\n\n{link}\n\n"
                f"Посилання одноразове й діє {LINK_MINUTES} хвилин. "
                "Якщо ви не запитували зміну пароля, проігноруйте цей лист.",
                digest,
            )
        flash("Якщо для цієї адреси доступне відновлення, ви отримаєте лист із посиланням.", "success")
        return redirect(url_for("forgot_password"))

    @app.route("/reset-password", methods=["GET", "POST"])
    def reset_password():
        if request.method == "GET":
            return render_template("reset_password.html")
        token = request.form.get("token", "").strip()
        digest = hashlib.sha256(token.encode()).digest()
        password = request.form.get("password", "")
        errors = password_errors(password)
        if password != request.form.get("confirm_password", ""):
            errors.append("Паролі не збігаються.")
        if errors:
            for error in errors:
                flash(error)
            return render_template("reset_password.html", token=token)
        with closing(connect()) as db, db:
            email = replace_password(db, digest, password)
        if not email:
            flash("Посилання недійсне або прострочене. Запросіть новий лист.")
            return redirect(url_for("forgot_password"))
        session.clear()
        notify(
            email, "Пароль змінено",
            "Пароль вашого акаунта змінено. Усі попередні сеанси завершено. "
            "Якщо це зробили не ви, відновіть пароль та зверніться до адміністратора.",
        )
        flash("Пароль змінено. Увійдіть із новим паролем.", "success")
        return redirect(url_for("login"))
