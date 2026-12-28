import time
from functools import lru_cache

from werkzeug.security import check_password_hash, generate_password_hash


ATTEMPT_LIMIT = 5
WINDOW_SECONDS = 15 * 60
LOCK_SECONDS = 15 * 60


def init_login_security(db):
    columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
    for name, definition in (
        ("role", "TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin'))"),
        ("blocked", "INTEGER NOT NULL DEFAULT 0"),
        ("session_version", "INTEGER NOT NULL DEFAULT 0"),
    ):
        if name not in columns:
            db.execute(f"ALTER TABLE users ADD COLUMN {name} {definition}")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL,
            ip TEXT NOT NULL,
            attempted_at INTEGER NOT NULL,
            result TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS attempts_by_email ON login_attempts(email, id);
        CREATE TABLE IF NOT EXISTS login_failures (
            email TEXT NOT NULL,
            failed_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS failures_by_email ON login_failures(email, failed_at);
        CREATE INDEX IF NOT EXISTS failures_by_time ON login_failures(failed_at);
    """)
    if "method" not in {row["name"] for row in db.execute("PRAGMA table_info(login_attempts)")}:
        db.execute("ALTER TABLE login_attempts ADD COLUMN method TEXT NOT NULL DEFAULT 'password'")


@lru_cache(maxsize=1)
def dummy_hash():
    # Check a password even for an unknown address.
    return generate_password_hash("unused", method="scrypt")


def locked_until(db, email):
    row = db.execute(
        "SELECT COUNT(*) AS total, MAX(failed_at) AS latest FROM login_failures WHERE email = ?",
        (email,),
    ).fetchone()
    return row["latest"] + LOCK_SECONDS if row["total"] >= ATTEMPT_LIMIT else 0


def login_user(db, email):
    return db.execute(
        """SELECT id, email, password_hash, blocked, session_version, two_factor_enabled
           FROM users WHERE email = ?""",
        (email,),
    ).fetchone()


def record_failure(db, email, now):
    # Keep the full set of failures until a lock started by the last one expires.
    db.execute("DELETE FROM login_failures WHERE failed_at <= ?", (now - WINDOW_SECONDS - LOCK_SECONDS,))
    db.execute(
        "DELETE FROM login_failures WHERE email = ? AND failed_at <= ?",
        (email, now - WINDOW_SECONDS),
    )
    db.execute("INSERT INTO login_failures VALUES (?, ?)", (email, now))
    return locked_until(db, email)


def authenticate(db, email, password, ip):
    user = login_user(db, email)
    valid = False
    if not (user and user["blocked"]) and locked_until(db, email) <= time.time():
        # Run scrypt outside the write transaction, then recheck access under the lock.
        valid = check_password_hash(user["password_hash"] if user else dummy_hash(), password)

    db.execute("BEGIN IMMEDIATE")
    current = login_user(db, email)
    return record_login(db, email, ip, current, valid and current == user, "password")


def record_login(db, email, ip, current, valid, method):
    """Apply the same lockout and second factor to every sign-in method."""
    now = int(time.time())
    until = locked_until(db, email)
    if current and current["blocked"]:
        result = "blocked"
    elif until > now:
        result = "locked"
    elif valid and current:
        result = "otp_pending" if current["two_factor_enabled"] else "success"
        if result == "success":
            db.execute("DELETE FROM login_failures WHERE email = ?", (email,))
    else:
        until = record_failure(db, email, now)
        result = "limit" if until > now else "failed"

    attempt = db.execute(
        "INSERT INTO login_attempts (email, ip, attempted_at, result, method) VALUES (?, ?, ?, ?, ?)",
        (email, ip, now, result, method),
    )
    user = current if result in ("success", "otp_pending") else None
    return user, result, max(0, until - now), attempt.lastrowid
