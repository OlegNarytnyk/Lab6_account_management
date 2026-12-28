import hashlib
import re
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from email import policy
from email.parser import BytesParser
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import patch

from werkzeug.security import check_password_hash, generate_password_hash

from app import create_app


class PasswordResetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_hash = generate_password_hash("Before1!")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "accounts.db"
        self.outbox = Path(directory.name) / "outbox"
        self.app = create_app({
            "TESTING": True, "DATABASE": self.database, "OUTBOX": self.outbox,
            "APP_BASE_URL": "https://accounts.example.org", "SMTP_HOST": "",
            "SMTP_USERNAME": "", "MAIL_FROM": "",
        })
        self.client = self.app.test_client()
        self.sql(
            "INSERT INTO users (email, password_hash, activated_at) VALUES (?, ?, 1)",
            ("one@example.org", self.old_hash),
        )

    def sql(self, statement, params=()):
        with closing(sqlite3.connect(self.database)) as db, db:
            return db.execute(statement, params).fetchall()

    def post(self, path, client=None, **data):
        client = client or self.client
        client.get(path)
        with client.session_transaction() as session:
            data["csrf"] = session["csrf"]
        return client.post(path, data=data)

    def request_link(self):
        response = self.post("/forgot-password", email=" ONE@example.org ")
        self.assertEqual(response.location, "/forgot-password")
        message_path, = self.outbox.glob("*.eml")
        mail = BytesParser(policy=policy.default).parsebytes(message_path.read_bytes())
        message_path.unlink()
        self.assertEqual(mail["To"], "one@example.org")
        link = re.search(r"https://accounts\.example\.org/reset-password#([\w-]{43})", mail.get_content())
        self.assertIsNotNone(link)
        return link[1]

    def reset(self, token, password="After123!", client=None):
        return self.post("/reset-password", client, token=token, password=password, confirm_password=password)

    def test_reset_once_and_revoke_sessions(self):
        other = self.app.test_client()
        self.post("/login", other, email="one@example.org", password="Before1!")
        token = self.request_link()
        self.assertEqual(other.get("/profile").status_code, 200)
        self.assertEqual(self.sql("SELECT token_hash FROM password_resets"), [(hashlib.sha256(token.encode()).digest(),)])
        self.assertEqual(self.reset(token).location, "/login")
        self.assertEqual(other.get("/profile").location, "/login")
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.assertFalse(self.sql("SELECT * FROM password_resets"))
        self.assertEqual(self.reset(token, "Replace1!").location, "/forgot-password")
        self.assertTrue(check_password_hash(self.sql("SELECT password_hash FROM users")[0][0], "After123!"))
        self.assertEqual(self.post("/login", email="one@example.org", password="Before1!").status_code, 200)
        self.assertEqual(self.post("/login", email="one@example.org", password="After123!").location, "/profile")
        path, = self.outbox.glob("*.eml")
        notice = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        self.assertEqual(notice["Subject"], "Пароль змінено")
        self.assertNotIn("After123!", notice.get_content())

    def test_cooldown_reissue_and_expiry(self):
        with patch("password_reset.time") as clock:
            clock.time.return_value = 1000
            first = self.request_link()
            self.post("/forgot-password", email="one@example.org")
            self.assertFalse(list(self.outbox.glob("*.eml")))
            clock.time.return_value += 60
            second = self.request_link()
            self.assertNotEqual(first, second)
            self.assertEqual(self.reset(first).location, "/forgot-password")
            clock.time.return_value += 900
            self.assertEqual(self.reset(second).location, "/forgot-password")
        self.assertEqual(self.sql("SELECT password_hash FROM users"), [(self.old_hash,)])

    def test_invalid_password_does_not_consume_link(self):
        token = self.request_link()
        self.assertIn("щонайменше", self.reset(token, "weak").text)
        mismatch = self.post("/reset-password", token=token, password="After123!", confirm_password="other")
        self.assertIn("не збігаються", mismatch.text)
        self.assertNotIn("After123!", mismatch.text)
        self.assertEqual(self.reset("invalid").location, "/forgot-password")
        self.assertEqual(self.reset(token).location, "/login")

    def test_unknown_address_and_blocked_account(self):
        def message(email):
            result = self.post("/forgot-password", email=email)
            return self.client.get(result.location).text

        unknown = message("missing@example.org")
        self.assertFalse(self.outbox.exists())
        self.assertEqual(unknown, message("one@example.org"))
        self.sql("UPDATE users SET blocked=1, session_version=session_version+1")
        self.assertEqual(unknown, message("one@example.org"))
        self.assertEqual(len(list(self.outbox.glob("*.eml"))), 1)

    def test_block_after_request_invalidates_link_even_after_unblock(self):
        token = self.request_link()
        self.sql("UPDATE users SET blocked=1, session_version=session_version+1")
        self.assertEqual(self.reset(token).location, "/forgot-password")
        self.sql("UPDATE users SET blocked=0")
        self.assertEqual(self.reset(token).location, "/forgot-password")

    def test_reset_preserves_two_factor_and_cancels_pending_code(self):
        self.sql("UPDATE users SET two_factor_enabled=1")
        token = self.request_link()
        pending = self.app.test_client()
        response = self.post("/login", pending, email="one@example.org", password="Before1!")
        self.assertEqual(response.location, "/2fa")
        self.assertTrue(self.sql("SELECT id FROM otp_challenges"))
        self.assertEqual(self.reset(token).location, "/login")
        self.assertFalse(self.sql("SELECT id FROM otp_challenges"))
        self.assertEqual(self.post("/login", email="one@example.org", password="After123!").location, "/2fa")

    def test_mail_failure_allows_retry(self):
        with patch("password_reset.send_email", side_effect=OSError), self.assertLogs(level="WARNING"):
            self.post("/forgot-password", email="one@example.org")
        self.assertFalse(self.sql("SELECT * FROM password_resets"))
        self.assertTrue(self.request_link())

    def test_smtp_dispatch_uses_configured_host_for_link(self):
        delivered = Event()
        self.app.config["SMTP_HOST"] = "smtp.example.org"
        with patch("password_reset.send_email", side_effect=lambda *args: delivered.set()) as mail:
            self.post("/forgot-password", email="one@example.org")
            self.assertTrue(delivered.wait(timeout=3))
            self.assertIn("https://accounts.example.org/reset-password#", mail.call_args.args[3])

    def test_only_one_simultaneous_reset_can_succeed(self):
        token = self.request_link()
        barrier = Barrier(2)

        def attempt(password):
            client = self.app.test_client()
            barrier.wait(timeout=5)
            return self.reset(token, password, client).location

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(attempt, ["After123!", "After456!"]))
        self.assertCountEqual(results, ["/login", "/forgot-password"])

    def test_csrf_and_response_headers(self):
        self.assertIn("Забули пароль?", self.client.get("/login").text)
        for path in ("/forgot-password", "/reset-password"):
            self.assertEqual(self.client.post(path).status_code, 400)
        page = self.client.get("/reset-password")
        self.assertEqual(page.headers["Referrer-Policy"], "no-referrer")
        self.assertTrue(page.cache_control.no_store)
