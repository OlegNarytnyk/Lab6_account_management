import os
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from dotenv import load_dotenv
from email_validator import EmailNotValidError, validate_email
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash

from activation import activate_account, cancel_activation, init_activation, issue_activation
from admin import register_admin
from google_oidc import init_google, register_google
from login_security import authenticate, init_login_security
from mail_delivery import send_activation
from password_reset import init_password_reset, register_password_reset
from registration_captcha import init_captcha, issue_captcha, verify_captcha
from two_factor import init_two_factor, register_two_factor


def password_errors(password):
    errors = []
    if len(password) < 8:
        errors.append("Пароль має містити щонайменше 8 символів.")
    if not any(c.isupper() for c in password):
        errors.append("Додайте велику літеру.")
    if not any(c.islower() for c in password):
        errors.append("Додайте малу літеру.")
    if not any(c.isdecimal() for c in password):
        errors.append("Додайте цифру.")
    if not any(not c.isalnum() and not c.isspace() for c in password):
        errors.append("Додайте спеціальний символ, наприклад ! або #.")
    return errors


def create_app(config=None):
    app = Flask(__name__)
    load_dotenv(Path(app.root_path) / ".env")
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=Path(app.instance_path) / "accounts.sqlite3",
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=16384,
        APP_BASE_URL=os.getenv("APP_BASE_URL", "http://127.0.0.1:5050"),
        GOOGLE_CLIENT_ID=os.getenv("GOOGLE_CLIENT_ID", ""),
        GOOGLE_CLIENT_SECRET=os.getenv("GOOGLE_CLIENT_SECRET", ""),
        SMTP_HOST=os.getenv("SMTP_HOST", ""),
        SMTP_PORT=os.getenv("SMTP_PORT", "587"),
        SMTP_USERNAME=os.getenv("SMTP_USERNAME", ""),
        SMTP_PASSWORD=os.getenv("SMTP_PASSWORD", ""),
        MAIL_FROM=os.getenv("MAIL_FROM", ""),
        OUTBOX=Path(app.instance_path) / "outbox",
    )
    app.config.update(config or {})
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)

    def connect():
        db = sqlite3.connect(app.config["DATABASE"])
        db.row_factory = sqlite3.Row
        return db

    with closing(connect()) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        init_captcha(db)
        init_activation(db)
        init_login_security(db)
        init_two_factor(db)
        init_google(db)
        init_password_reset(db)

    register_admin(app, connect)
    register_password_reset(app, connect, password_errors)
    start_two_factor = register_two_factor(app, connect)

    def request_activation(user_id):
        with closing(connect()) as db, db:
            invitation = issue_activation(db, user_id)
        if not invitation:
            flash("Якщо акаунт ще не активовано, повторіть запит через хвилину.")
            return
        email, token = invitation
        # Keep the token out of HTTP request URLs and access logs.
        base = app.config["APP_BASE_URL"].rstrip("/")
        link = f"{base}{url_for('activate')}#{token}"
        try:
            send_activation(app.config, email, link)
        except (OSError, ValueError) as error:
            with closing(connect()) as db, db:
                cancel_activation(db, token)
            app.logger.warning("Activation email failed (%s)", type(error).__name__)
            flash("Не вдалося надіслати лист. Повторіть запит у профілі.")
            return
        if app.config["SMTP_HOST"]:
            flash("Лист для активації надіслано. Посилання діє одну годину.", "success")
        else:
            flash("Локальний режим. Лист для активації збережено в instance/outbox.", "success")

    @app.before_request
    def load_user_and_protect_forms():
        if request.endpoint == "static":
            return
        g.user = None
        if "user_id" in session:
            with closing(connect()) as db:
                g.user = db.execute(
                    """SELECT id, email, activated_at, role, session_version, two_factor_enabled,
                              google_sub IS NOT NULL AS google_linked FROM users
                       WHERE id = ? AND session_version = ? AND blocked = 0""",
                    (session["user_id"], session.get("session_version")),
                ).fetchone()
            if not g.user:
                session.clear()
        if request.method == "POST":
            token = request.form.get("csrf", "")
            if "csrf" not in session or not token.isascii() or not secrets.compare_digest(
                token, session["csrf"]
            ):
                abort(400)
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(32)

    @app.after_request
    def prevent_cached_profile(response):
        if request.endpoint != "static":
            response.cache_control.no_store = True
        if request.endpoint in ("google_callback", "reset_password"):
            response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def index():
        return redirect(url_for("profile" if "user_id" in session else "login"))

    @app.post("/register/captcha")
    def refresh_captcha():
        with closing(connect()) as db, db:
            return issue_captcha(db, session["csrf"], request.form.get("captcha_id"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            errors = password_errors(password)
            try:
                validate_email(email, check_deliverability=False, allow_smtputf8=False)
            except EmailNotValidError:
                errors.insert(0, "Введіть коректну електронну адресу.")
            with closing(connect()) as db, db:
                valid_captcha = verify_captcha(
                    db, session["csrf"], request.form.get("captcha_id", ""),
                    request.form.get("captcha", ""),
                )
            if not valid_captcha:
                errors.append("Код CAPTCHA неправильний або застарів. Введіть новий код.")
            if not errors:
                with closing(connect()) as db, db:
                    result = db.execute(
                        "INSERT INTO users (email, password_hash) VALUES (?, ?) "
                        "ON CONFLICT(email) DO NOTHING",
                        (email, generate_password_hash(password, method="scrypt")),
                    )
                if result.rowcount:
                    flash("Акаунт створено. Увійдіть за допомогою пошти й пароля.", "success")
                    request_activation(result.lastrowid)
                    return redirect(url_for("login"))
                errors.append("Ця адреса вже зареєстрована.")
            for error in errors:
                flash(error)
        with closing(connect()) as db, db:
            captcha = issue_captcha(db, session["csrf"])
        return render_template("auth.html", registering=True, captcha=captcha)

    @app.route("/activate", methods=["GET", "POST"])
    def activate():
        if request.method == "GET":
            return render_template("activate.html")
        with closing(connect()) as db, db:
            activated = activate_account(db, request.form.get("token", ""))
        if activated:
            flash("Акаунт активовано. Електронну адресу підтверджено.", "success")
        else:
            flash("Посилання недійсне або прострочене. Запросіть новий лист у профілі.")
        return redirect(url_for("index"))

    @app.post("/activate/resend")
    def resend_activation():
        if "user_id" not in session:
            return redirect(url_for("login"))
        request_activation(session["user_id"])
        return redirect(url_for("profile"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            with closing(connect()) as db, db:
                user, result, retry, attempt_id = authenticate(
                    db, email, request.form.get("password", ""), request.remote_addr or "—"
                )
            return finish_login(user, result, retry, attempt_id)
        return render_template("auth.html", registering=False)

    def finish_login(user, result, retry, attempt_id):
        if user:
            if result == "otp_pending":
                if g.user:
                    session.clear()
                return start_two_factor(user, "login", attempt_id)
            session.clear()
            session["user_id"] = user["id"]
            session["session_version"] = user["session_version"]
            return redirect(url_for("profile"))
        if result in ("limit", "locked"):
            minutes = (retry + 59) // 60
            flash(f"Забагато спроб входу. Спробуйте знову через {minutes} хв.")
            return render_template("auth.html", registering=False), 429, {"Retry-After": str(retry)}
        if result == "blocked":
            flash("Акаунт заблоковано адміністратором.")
            return render_template("auth.html", registering=False), 403
        flash("Неправильна пошта або пароль.")
        return render_template("auth.html", registering=False)

    register_google(app, connect, finish_login)

    @app.get("/profile")
    def profile():
        if not g.user:
            return redirect(url_for("login"))
        return render_template("profile.html", user=g.user)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":
    create_app().run(port=5050)
