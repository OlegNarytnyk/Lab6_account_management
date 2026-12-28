import time
from contextlib import closing
from datetime import datetime
from functools import wraps
from zoneinfo import ZoneInfo

import click
from flask import abort, flash, g, redirect, render_template, request, url_for

from login_security import ATTEMPT_LIMIT, LOCK_SECONDS


PAGE_SIZE = 20
KYIV = ZoneInfo("Europe/Kyiv")
RESULTS = {
    "success": "Успішний вхід",
    "failed": "Неправильні дані",
    "limit": "Перевищено ліміт",
    "locked": "Тимчасове блокування",
    "blocked": "Блокування адміністратором",
    "otp_pending": "Потрібна 2FA",
    "otp_failed": "Неправильний код 2FA",
    "otp_expired": "Код 2FA прострочено",
    "otp_error": "Код 2FA не надіслано",
}


def admin_required(view):
    @wraps(view)
    def protected(*args, **kwargs):
        if not g.user:
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return protected


def register_admin(app, connect):
    @app.cli.command("make-admin")
    @click.argument("email")
    def make_admin(email):
        """Grant admin access to an active, verified account."""
        with closing(connect()) as db, db:
            result = db.execute(
                """UPDATE users SET role = 'admin', session_version = session_version + 1
                   WHERE email = ? AND activated_at IS NOT NULL AND blocked = 0 AND role = 'user'""",
                (email.strip().lower(),),
            )
            if not result.rowcount:
                raise click.ClickException("Не знайдено активованого незаблокованого користувача без прав адміністратора.")
        click.echo("Права адміністратора надано. Увійдіть в акаунт знову.")

    @app.template_filter("kyiv_time")
    def kyiv_time(timestamp):
        return datetime.fromtimestamp(timestamp, KYIV).strftime("%d.%m.%Y %H:%M:%S")

    @app.get("/admin")
    @admin_required
    def admin():
        journal = request.args.get("tab") == "journal"
        query = request.args.get("q", "").strip().lower()[:254]
        exact = journal and request.args.get("exact") == "1"
        page = max(1, request.args.get("page", 1, type=int))
        table = "login_attempts" if journal else "users"
        match = "email = ?" if exact else "instr(email, ?) > 0"
        with closing(connect()) as db:
            total = db.execute(
                f"SELECT COUNT(*) FROM {table} WHERE {match}", (query,)
            ).fetchone()[0]
            pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
            page = min(page, pages)
            params = (query, PAGE_SIZE, (page - 1) * PAGE_SIZE)
            if journal:
                rows = db.execute(
                    f"""SELECT a.email, a.attempted_at, a.ip, a.result, a.method,
                              (SELECT COUNT(*) FROM login_attempts WHERE email = a.email) AS attempts
                       FROM login_attempts a WHERE {match}
                       ORDER BY a.id DESC LIMIT ? OFFSET ?""", params,
                ).fetchall()
            else:
                rows = db.execute(
                    """SELECT u.id, u.email, u.role, u.activated_at, u.blocked,
                              (SELECT MAX(failed_at) + ? FROM login_failures
                               WHERE email = u.email HAVING COUNT(*) >= ?) AS locked_until,
                              (SELECT COUNT(*) FROM login_attempts WHERE email = u.email) AS attempts
                       FROM users u WHERE instr(u.email, ?) > 0
                       ORDER BY u.id DESC LIMIT ? OFFSET ?""",
                    (LOCK_SECONDS, ATTEMPT_LIMIT, *params),
                ).fetchall()
        return render_template(
            "admin.html", rows=rows, journal=journal, query=query, total=total,
            page=page, pages=pages, results=RESULTS, now=int(time.time()), exact=exact,
        )

    @app.post("/admin/users/<int:user_id>/<action>")
    @admin_required
    def change_access(user_id, action):
        if action not in ("block", "unblock"):
            abort(404)
        if user_id == g.user["id"]:
            abort(403)
        block = action == "block"
        with closing(connect()) as db, db:
            row = db.execute(
                """UPDATE users SET blocked = ?, session_version = session_version + ?
                   WHERE id = ? RETURNING email""",
                (block, int(block), user_id),
            ).fetchone()
            if not row:
                abort(404)
            db.execute("DELETE FROM otp_challenges WHERE user_id = ?", (user_id,))
            if not block:
                db.execute("DELETE FROM login_failures WHERE email = ?", (row["email"],))
        status = "заблоковано" if block else "розблоковано"
        flash(f"Акаунт {row['email']} {status}.", "success")
        return redirect(url_for("admin", q=request.args.get("q", ""), page=request.args.get("page", 1, type=int)))
