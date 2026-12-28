import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app import create_app


class TwoFactorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = generate_password_hash("Example1!")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "test.sqlite3"
        self.outbox = Path(directory.name) / "outbox"
        self.app = create_app({
            "TESTING": True, "DATABASE": self.database, "OUTBOX": self.outbox,
            "SMTP_HOST": "", "SMTP_USERNAME": "", "MAIL_FROM": "",
        })
        self.client = self.app.test_client()
        self.sql(
            "INSERT INTO users (email, password_hash, activated_at, role) VALUES (?, ?, 1, 'admin')",
            ("test@example.org", self.password_hash),
        )

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.database)) as db, db:
            return db.execute(statement, args).fetchall()

    def post(self, path, client=None, **data):
        client = client or self.client
        client.get("/login")
        with client.session_transaction() as session:
            data["csrf"] = session["csrf"]
        return client.post(path, data=data)

    def login(self, client=None, password="Example1!"):
        return self.post("/login", client, email="test@example.org", password=password)

    def read_code(self):
        messages = list(self.outbox.glob("*.eml"))
        self.assertEqual(len(messages), 1)
        message = BytesParser(policy=policy.default).parsebytes(messages[0].read_bytes())
        messages[0].unlink()
        self.assertEqual(message["To"], "test@example.org")
        return re.search(r"код: ([0-9]{6})", message.get_content())[1]

    def start_login(self):
        self.sql("UPDATE users SET two_factor_enabled = 1")
        self.assertEqual(self.login().location, "/2fa")
        return self.read_code()

    def test_enable_login_disable_and_session_revocation(self):
        other = self.app.test_client()
        self.login(other)
        self.login()
        self.assertIn("Увімкнути 2FA", self.client.get("/profile").text)
        self.assertEqual(self.post("/profile/2fa/enable").location, "/2fa")
        self.assertEqual(self.sql("SELECT two_factor_enabled FROM users"), [(0,)])
        self.assertEqual(self.post("/2fa", code=self.read_code()).location, "/profile")
        self.assertEqual(other.get("/profile").location, "/login")
        self.assertIn("Вимкнути 2FA", self.client.get("/profile").text)
        self.post("/logout")
        self.assertEqual(self.login().location, "/2fa")
        code = self.read_code()
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.assertEqual(self.client.get("/admin").location, "/login")
        self.assertEqual(self.sql("SELECT result FROM login_attempts ORDER BY id DESC LIMIT 1"), [("otp_pending",)])
        self.assertEqual(self.post("/2fa", code=code).location, "/profile")
        self.assertEqual(self.client.get("/admin").status_code, 200)
        self.assertEqual(self.sql("SELECT result FROM login_attempts ORDER BY id DESC LIMIT 1"), [("success",)])
        self.post("/profile/2fa/disable")
        self.assertEqual(self.sql("SELECT two_factor_enabled FROM users"), [(1,)])
        self.post("/2fa", code=self.read_code())
        self.assertEqual(self.sql("SELECT two_factor_enabled FROM users"), [(0,)])
        self.post("/logout")
        self.assertEqual(self.login().location, "/profile")

    def test_binding_and_single_use(self):
        with patch("two_factor.secrets.randbelow", return_value=39):
            code = self.start_login()
        self.assertEqual(code, "000039")
        other = self.app.test_client()
        self.post("/2fa", other, code=code)
        self.assertEqual(other.get("/profile").location, "/login")
        self.assertNotIn(code, self.client.get("/2fa").text)
        cookie = self.client.get_cookie("session")
        other.set_cookie("session", cookie.value)
        self.post("/2fa", code=code)
        self.post("/2fa", other, code=code)
        self.assertEqual(other.get("/profile").location, "/login")
        self.assertEqual(self.sql("SELECT * FROM otp_challenges"), [])

    def test_resend_throttle_replacement_and_expiry(self):
        with patch("two_factor.time") as clock, patch("two_factor.secrets.randbelow", side_effect=[1, 2]):
            clock.time.return_value = 1000
            old_code = self.start_login()
            self.post("/2fa", action="resend")
            self.assertFalse(list(self.outbox.iterdir()))
            clock.time.return_value += 60
            self.post("/2fa", action="resend")
            new_code = self.read_code()
            self.assertNotEqual(old_code, new_code)
            self.assertEqual(self.post("/2fa", code=old_code).location, "/2fa")
            self.assertEqual(self.sql("SELECT failures FROM otp_challenges"), [(1,)])
            clock.time.return_value += 300
            self.post("/2fa", code=new_code)
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.assertEqual(self.sql("SELECT result FROM login_attempts"), [("otp_expired",)])

    def test_wrong_code_locks_login(self):
        self.start_login()
        for _ in range(5):
            self.post("/2fa", code="wrong")
        self.assertEqual(self.login().status_code, 429)
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.assertEqual(self.sql("SELECT result FROM login_attempts ORDER BY id"), [("limit",), ("locked",)])

    def test_settings_require_their_own_code(self):
        login_code = self.start_login()
        self.post("/2fa", code=login_code)
        self.assertEqual(self.post("/profile/2fa/enable").status_code, 400)
        self.post("/profile/2fa/disable")
        actual_code = self.read_code()
        for _ in range(5):
            self.post("/2fa", code="invalid")
        self.post("/2fa", code=actual_code)
        self.assertEqual(self.sql("SELECT two_factor_enabled FROM users"), [(1,)])
        self.assertEqual(self.client.get("/profile").status_code, 200)

    def test_intervening_admin_block(self):
        code = self.start_login()
        self.sql("UPDATE users SET blocked = 1, session_version = session_version + 1")
        self.post("/2fa", code=code)
        self.assertEqual(self.client.get("/profile").location, "/login")

    def test_unverified_user_and_csrf(self):
        self.sql("UPDATE users SET activated_at = NULL")
        self.assertEqual(self.post("/profile/2fa/enable").location, "/login")
        self.login()
        self.assertNotIn("Увімкнути 2FA", self.client.get("/profile").text)
        self.post("/profile/2fa/enable")
        self.assertEqual(self.sql("SELECT * FROM otp_challenges"), [])
        for path in ("/profile/2fa/enable", "/profile/2fa/disable", "/2fa"):
            self.assertEqual(self.client.post(path).status_code, 400)

    def test_wrong_password_or_delivery_failure_never_logs_in(self):
        self.sql("UPDATE users SET two_factor_enabled = 1")
        with patch("two_factor.send_email", side_effect=OSError) as mail:
            self.login(password="wrong")
            mail.assert_not_called()
            with self.assertLogs(level="WARNING"):
                self.login()
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.assertEqual(self.sql("SELECT * FROM otp_challenges"), [])
        self.assertEqual(self.sql("SELECT result FROM login_attempts ORDER BY id"), [("failed",), ("otp_error",)])
