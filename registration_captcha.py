import base64
import hashlib
import secrets
import time

from captcha.image import ImageCaptcha


ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
TTL_SECONDS = 300


def init_captcha(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS registration_captchas (
            challenge_key BLOB PRIMARY KEY,
            answer TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )
    """)
    db.execute("CREATE INDEX IF NOT EXISTS captcha_expiry ON registration_captchas(expires_at)")


def challenge_key(csrf, challenge_id):
    # Bind each form to its session while allowing multiple registration tabs.
    return hashlib.sha256(f"{csrf}:{challenge_id}".encode()).digest()


def issue_captcha(db, csrf, previous_id=None):
    challenge_id = secrets.token_hex(16)
    answer = "".join(secrets.choice(ALPHABET) for _ in range(5))
    image = ImageCaptcha(width=200, height=70).generate(
        answer, bg_color=(238, 244, 245), fg_color=(23, 50, 66, 255)
    )
    now = int(time.time())
    db.execute("DELETE FROM registration_captchas WHERE expires_at <= ?", (now,))
    if previous_id:
        db.execute(
            "DELETE FROM registration_captchas WHERE challenge_key = ?",
            (challenge_key(csrf, previous_id),),
        )
    db.execute(
        "INSERT INTO registration_captchas (challenge_key, answer, expires_at) VALUES (?, ?, ?)",
        (challenge_key(csrf, challenge_id), answer, now + TTL_SECONDS),
    )
    return {
        "id": challenge_id,
        "image": "data:image/png;base64," + base64.b64encode(image.getvalue()).decode("ascii"),
    }


def verify_captcha(db, csrf, challenge_id, answer):
    # Consume the challenge atomically, even on a wrong answer.
    row = db.execute(
        "DELETE FROM registration_captchas WHERE challenge_key = ? RETURNING answer, expires_at",
        (challenge_key(csrf, challenge_id),),
    ).fetchone()
    return (
        row is not None
        and row["expires_at"] > time.time()
        and answer.isascii()
        and secrets.compare_digest(row["answer"], answer.strip().upper())
    )
