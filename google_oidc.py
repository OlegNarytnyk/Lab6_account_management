import secrets
import sqlite3
import time
from contextlib import closing

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.flask_client import OAuth
from email_validator import validate_email
from flask import flash, g, redirect, render_template, request, session, url_for
from requests import RequestException
from werkzeug.security import generate_password_hash

from login_security import login_user, record_login
from registration_captcha import issue_captcha, verify_captcha


DISCOVERY = "https://accounts.google.com/.well-known/openid-configuration"
FLOW_LIFETIME = 600


def init_google(db):
    columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
    if "google_sub" not in columns:
        db.execute("ALTER TABLE users ADD COLUMN google_sub TEXT")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS google_identity ON users(google_sub)")


def verified_identity(token):
    # Authlib validates the ID token signature, issuer, audience, expiry and nonce.
    claims = token.get("userinfo")
    if not token.get("id_token") or not claims or claims.get("email_verified") is not True:
        raise ValueError("Verified Google identity required")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > 255:
        raise ValueError("Missing subject")
    email = claims.get("email")
    if not isinstance(email, str):
        raise ValueError("Missing email")
    validate_email(email, check_deliverability=False, allow_smtputf8=False)
    return sub, email.lower()


def link_google(db, sub, email):
    # Require a signed-in local account. Matching email alone never grants access.
    try:
        linked = db.execute(
            """UPDATE users SET google_sub = ?
               WHERE id = ? AND session_version = ? AND email = ? AND blocked = 0
                 AND activated_at IS NOT NULL AND google_sub IS NULL""",
            (sub, g.user["id"], g.user["session_version"], email),
        ).rowcount
    except sqlite3.IntegrityError:
        linked = 0
    if linked:
        flash("Google підключено. Тепер можна входити через Google.", "success")
    else:
        flash("Не вдалося підключити Google. Виберіть акаунт із такою ж поштою, як у профілі.")
    return redirect(url_for("profile"))


def register_google(app, connect, finish_login):
    app.config["GOOGLE_ENABLED"] = bool(app.config["GOOGLE_CLIENT_ID"] and app.config["GOOGLE_CLIENT_SECRET"])
    google = OAuth(app).register(
        name="google",
        client_id=app.config["GOOGLE_CLIENT_ID"],
        client_secret=app.config["GOOGLE_CLIENT_SECRET"],
        server_metadata_url=DISCOVERY,
        client_kwargs={"scope": "openid email", "code_challenge_method": "S256", "default_timeout": 10},
    )

    @app.post("/auth/google")
    def google_start():
        if not app.config["GOOGLE_ENABLED"]:
            flash("Вхід через Google ще не налаштовано.")
            return redirect(url_for("index"))
        link = request.form.get("action") == "link"
        if link != bool(g.user) or (link and (g.user["activated_at"] is None or g.user["google_linked"])):
            return redirect(url_for("index"))

        state = secrets.token_urlsafe(32)
        callback = app.config["APP_BASE_URL"].rstrip("/") + url_for("google_callback")
        session.pop("google_signup", None)
        session["google_flow"] = {
            "state": state, "user_id": session.get("user_id"), "expires": time.time() + FLOW_LIFETIME,
        }
        try:
            return google.authorize_redirect(callback, state=state, prompt="select_account")
        except (AuthlibBaseError, RequestException, ValueError) as error:
            session.pop("google_flow", None)
            app.logger.warning("Google discovery failed (%s)", type(error).__name__)
            flash("Не вдалося підключитися до Google. Повторіть спробу пізніше.")
            return redirect(url_for("index"))

    @app.get("/auth/google/callback")
    def google_callback():
        flow = session.pop("google_flow", None)
        if (not app.config["GOOGLE_ENABLED"] or not flow or flow["expires"] <= time.time()
                or flow["state"] != request.args.get("state") or flow["user_id"] != session.get("user_id")):
            flash("Сеанс входу через Google недійсний. Почніть знову.")
            return redirect(url_for("index"))
        if request.args.get("error") or not request.args.get("code"):
            flash("Вхід через Google скасовано.")
            return redirect(url_for("index"))
        try:
            sub, email = verified_identity(google.authorize_access_token())
        except (AuthlibBaseError, RequestException, ValueError, KeyError) as error:
            app.logger.warning("Google sign-in failed (%s)", type(error).__name__)
            flash("Google не підтвердив особу або електронну адресу. Повторіть спробу.")
            return redirect(url_for("index"))

        with closing(connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if g.user:
                return link_google(db, sub, email)
            account = db.execute("SELECT email FROM users WHERE google_sub = ?", (sub,)).fetchone()
            if not account:
                if login_user(db, email):
                    flash("Ця пошта вже зареєстрована. Увійдіть із паролем і підключіть Google у профілі.")
                    return redirect(url_for("login"))
                session["google_signup"] = {
                    "sub": sub, "email": email, "expires": time.time() + FLOW_LIFETIME,
                }
                return redirect(url_for("google_signup"))
            if account["email"] != email:
                flash("Пошта Google відрізняється від адреси профілю. Зверніться до адміністратора.")
                return redirect(url_for("login"))
            outcome = google_login(db, email)
        return finish_login(*outcome)

    @app.route("/auth/google/register", methods=["GET", "POST"])
    def google_signup():
        identity = session.get("google_signup")
        if not identity or g.user or identity["expires"] <= time.time() or not app.config["GOOGLE_ENABLED"]:
            session.pop("google_signup", None)
            return redirect(url_for("index"))
        email = identity["email"]
        if request.method == "POST":
            with closing(connect()) as db, db:
                valid = verify_captcha(
                    db, session["csrf"], request.form.get("captcha_id", ""), request.form.get("captcha", "")
                )
            if valid:
                session.pop("google_signup")
                # The original schema requires a hash. No reusable local password is issued.
                password_hash = generate_password_hash(secrets.token_urlsafe(32), method="scrypt")
                with closing(connect()) as db, db:
                    created = db.execute(
                        """INSERT INTO users (email, google_sub, activated_at, password_hash)
                           VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING""",
                        (email, identity["sub"], int(time.time()), password_hash),
                    )
                    if not created.rowcount:
                        flash("Акаунт уже існує. Увійдіть знову.")
                        return redirect(url_for("login"))
                    outcome = google_login(db, email)
                return finish_login(*outcome)
            flash("Код CAPTCHA неправильний або застарів. Введіть новий код.")
        with closing(connect()) as db, db:
            captcha = issue_captcha(db, session["csrf"])
        return render_template("google_signup.html", email=email, captcha=captcha)


def google_login(db, email):
    user = login_user(db, email)
    return record_login(db, email, request.remote_addr or "—", user, True, "google")
