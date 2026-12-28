import hashlib
import secrets
import time


TOKEN_LIFETIME = 3600
RESEND_DELAY = 60


def init_activation(db):
    # Migrate databases created before email activation was added.
    columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
    for name, kind in (
        ("activated_at", "INTEGER"),
        ("activation_hash", "BLOB"),
        ("activation_sent_at", "INTEGER"),
    ):
        if name not in columns:
            db.execute(f"ALTER TABLE users ADD COLUMN {name} {kind}")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS activation_hash_idx ON users(activation_hash)")


def token_hash(token):
    return hashlib.sha256(token.encode()).digest()


def issue_activation(db, user_id):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    row = db.execute(
        """UPDATE users SET activation_hash = ?, activation_sent_at = ?
           WHERE id = ? AND activated_at IS NULL
             AND (activation_sent_at IS NULL OR activation_sent_at <= ?)
           RETURNING email""",
        (token_hash(token), now, user_id, now - RESEND_DELAY),
    ).fetchone()
    return (row["email"], token) if row else None


def cancel_activation(db, token):
    db.execute(
        "UPDATE users SET activation_hash = NULL, activation_sent_at = NULL WHERE activation_hash = ?",
        (token_hash(token),),
    )


def activate_account(db, token):
    now = int(time.time())
    # Checking and consuming the token in one update prevents parallel reuse.
    result = db.execute(
        """UPDATE users SET activated_at = ?, activation_hash = NULL, activation_sent_at = NULL
           WHERE activation_hash = ? AND activated_at IS NULL AND activation_sent_at > ?""",
        (now, token_hash(token), now - TOKEN_LIFETIME),
    )
    return result.rowcount == 1
