import hashlib
import re
import smtplib
import sqlite3
import ssl
import tempfile
import unittest
from contextlib import closing
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import check_password_hash

from app import create_app
from mail_delivery import smtp_tls_context
from registration_captcha import challenge_key


class AccountTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "test.sqlite3"
        self.outbox = Path(directory.name) / "outbox"
        self.client = create_app({
            "TESTING": True,
            "DATABASE": self.database,
            "APP_BASE_URL": "https://accounts.example.org",
            "SMTP_HOST": "",
            "SMTP_USERNAME": "",
            "MAIL_FROM": "",
            "OUTBOX": self.outbox,
        }).test_client()

    def answer_for(self, csrf, captcha_id):
        with closing(sqlite3.connect(self.database)) as db:
            return db.execute(
                "SELECT answer FROM registration_captchas WHERE challenge_key = ?",
                (challenge_key(csrf, captcha_id),),
            ).fetchone()[0]

    def form_data(self, path, email="one@example.org", password="Пароль1!"):
        page = self.client.get("/profile" if path == "/logout" else path)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
        data = dict(email=email, password=password, csrf=csrf)
        if path == "/register":
            captcha_id = re.search(r'name="captcha_id" value="([^"]+)"', page.text)[1]
            data.update(captcha_id=captcha_id, captcha=self.answer_for(csrf, captcha_id))
        return data

    def submit(self, path, email="one@example.org", password="Пароль1!"):
        return self.client.post(path, data=self.form_data(path, email, password))

    def activation_tokens(self):
        tokens = set()
        for path in self.outbox.glob("*.eml"):
            message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
            self.assertEqual(message["To"], "one@example.org")
            link = re.search(r"https://accounts\.example\.org/activate#([\w-]{43})", message.get_content())
            self.assertIsNotNone(link)
            tokens.add(link[1])
        return tokens

    def activate(self, token):
        csrf = self.form_data("/activate")["csrf"]
        return self.client.post("/activate", data={"csrf": csrf, "token": token}, follow_redirects=True)

    def resend(self):
        csrf = self.form_data("/profile")["csrf"]
        return self.client.post("/activate/resend", data={"csrf": csrf}, follow_redirects=True)

    def test_activation_changes_profile_once(self):
        self.submit("/register")
        token, = self.activation_tokens()
        self.submit("/login")
        self.assertIn("Очікує активації", self.client.get("/profile").text)
        with closing(sqlite3.connect(self.database)) as db:
            stored = db.execute("SELECT activation_hash FROM users").fetchone()[0]
            self.assertEqual(stored, hashlib.sha256(token.encode()).digest())
        self.assertIn("недійсне", self.activate("invalid").text)
        page = self.activate(token)
        self.assertIn("Активовано", page.text)
        self.assertNotIn("Надіслати лист повторно", page.text)
        self.assertIn("недійсне", self.activate(token).text)
        self.resend()
        self.assertEqual(self.activation_tokens(), {token})

    def test_activation_expires_after_one_hour(self):
        with patch("activation.time") as clock:
            clock.time.return_value = 1000
            self.submit("/register")
            token, = self.activation_tokens()
            clock.time.return_value = 4600
            self.assertIn("прострочене", self.activate(token).text)
        self.submit("/login")
        self.assertIn("Очікує активації", self.client.get("/profile").text)

    def test_resend_has_cooldown_and_replaces_token(self):
        with patch("activation.time") as clock:
            clock.time.return_value = 1000
            self.submit("/register")
            original, = self.activation_tokens()
            self.submit("/login")
            self.assertIn("повторіть запит через хвилину", self.resend().text)
            self.assertEqual(self.activation_tokens(), {original})
            clock.time.return_value += 60
            self.resend()
            replacement, = self.activation_tokens() - {original}
            self.assertIn("недійсне", self.activate(original).text)
            self.assertIn("Активовано", self.activate(replacement).text)

    def test_smtp_without_system_ca_bundle(self):
        empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch("mail_delivery.ssl.create_default_context", return_value=empty), \
                patch("mail_delivery.ssl.get_default_verify_paths") as paths:
            paths.return_value.capath = None
            context = smtp_tls_context()
        self.assertGreater(context.cert_store_stats()["x509_ca"], 0)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_smtp_delivery_and_activation_without_login(self):
        self.client.application.config.update(
            SMTP_HOST="smtp.example.org", SMTP_PORT=587,
            SMTP_USERNAME="sender@example.org", SMTP_PASSWORD="test-password",
        )
        with patch("mail_delivery.smtplib.SMTP") as connection:
            self.submit("/register")
            self.submit("/register")
            smtp = connection.return_value.__enter__.return_value
            smtp.starttls.assert_called_once()
            smtp.login.assert_called_once_with("sender@example.org", "test-password")
            smtp.send_message.assert_called_once()
            message = smtp.send_message.call_args.args[0]
        self.assertEqual(message["To"], "one@example.org")
        self.assertEqual(message["From"], "sender@example.org")
        self.assertFalse(self.outbox.exists())
        token = message.get_content().split("/activate#")[1].split()[0]
        page = self.activate(token)
        self.assertIn("Акаунт активовано", page.text)
        self.assertEqual(self.client.get("/profile").location, "/login")

    def test_delivery_error_allows_retry(self):
        with patch("app.send_activation", side_effect=smtplib.SMTPException), self.assertLogs(level="WARNING"):
            self.submit("/register")
        self.assertIn("Не вдалося надіслати лист", self.client.get("/login").text)
        self.submit("/login")
        self.resend()
        self.assertEqual(len(self.activation_tokens()), 1)

    def test_migrate_existing_account(self):
        path = self.database.with_name("previous.sqlite3")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT)")
            db.execute("INSERT INTO users VALUES (1, 'old@example.org', 'existing-hash')")
        create_app({"DATABASE": path})
        create_app({"DATABASE": path})
        with closing(sqlite3.connect(path)) as db:
            row = db.execute("SELECT email, password_hash, activated_at FROM users").fetchone()
        self.assertEqual(row, ("old@example.org", "existing-hash", None))

    def test_captcha_only_on_registration(self):
        page = self.client.get("/register")
        self.assertIn('src="data:image/png;base64,', page.text)
        self.assertTrue(page.cache_control.no_store)
        self.assertNotIn('name="captcha"', self.client.get("/login").text)

    def test_invalid_captcha_blocks_registration_and_consumes_attempt(self):
        for invalid in ({"captcha": ""}, {"captcha": "00000"}, {"captcha_id": "invalid"}):
            with self.subTest(invalid=invalid):
                data = self.form_data("/register")
                response = self.client.post("/register", data={**data, **invalid})
                self.assertIn("Код CAPTCHA", response.text)
                self.assertNotIn(data["captcha_id"], response.text)
                if "captcha" in invalid:
                    self.assertIn("Код CAPTCHA", self.client.post("/register", data=data).text)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM users").fetchone()[0], 0)

    def test_captcha_expires(self):
        with patch("registration_captcha.time") as clock:
            clock.time.return_value = 1000
            data = self.form_data("/register")
            clock.time.return_value = 1300
            self.assertIn("Код CAPTCHA", self.client.post("/register", data=data).text)

    def test_captcha_cannot_be_reused_after_success(self):
        data = self.form_data("/register")
        data["captcha"] = data["captcha"].lower()
        self.assertEqual(self.client.post("/register", data=data).location, "/login")
        data["email"] = "other@example.org"
        self.assertIn("Код CAPTCHA", self.client.post("/register", data=data).text)

    def test_captcha_belongs_to_session(self):
        data = self.form_data("/register")
        other = self.client.application.test_client()
        other.get("/login")
        with other.session_transaction() as session:
            other_data = {**data, "csrf": session["csrf"]}
        self.assertIn("Код CAPTCHA", other.post("/register", data=other_data).text)
        self.assertEqual(self.client.post("/register", data=data).location, "/login")

    def test_refresh_invalidates_old_image(self):
        data = self.form_data("/register")
        response = self.client.post("/register/captcha", data={
            "csrf": data["csrf"], "captcha_id": data["captcha_id"],
        })
        self.assertTrue(response.json["image"].startswith("data:image/png;base64,"))
        new_id = response.json["id"]
        self.assertNotEqual(new_id, data["captcha_id"])
        self.assertIn("Код CAPTCHA", self.client.post("/register", data=data).text)
        data.update(captcha_id=new_id, captcha=self.answer_for(data["csrf"], new_id))
        self.assertEqual(self.client.post("/register", data=data).location, "/login")

    def test_registration_and_hashes(self):
        self.assertEqual(self.submit("/register").location, "/login")
        self.assertIn("вже зареєстрована", self.submit("/register", "ONE@example.org").text)
        self.submit("/register", "two@example.org")
        with closing(sqlite3.connect(self.database)) as db:
            hashes = [row[0] for row in db.execute("SELECT password_hash FROM users")]
        self.assertEqual(len(set(hashes)), 2)
        for value in hashes:
            self.assertTrue(value.startswith("scrypt:"))
            self.assertTrue(check_password_hash(value, "Пароль1!"))

    def test_policy(self):
        for password in ("Ab1!", "abcdef1!", "ABCDEF1!", "Abcdefg!", "Abcdef12", "Abcdef1 "):
            with self.subTest(password=password):
                self.assertEqual(self.submit("/register", password=password).status_code, 200)
        self.assertEqual(self.submit("/register").location, "/login")

    def test_email(self):
        self.assertIn("коректну", self.submit("/register", "bad").text)

    def test_failed_login(self):
        self.submit("/register")
        for result in (self.submit("/login", password="wrong"), self.submit("/login", "x@y.org")):
            self.assertIn("Неправильна", result.text)
        self.assertEqual(self.client.get("/profile").location, "/login")

    def test_private_profile_and_logout(self):
        self.submit("/register")
        self.submit("/register", "two@example.org")
        self.assertEqual(self.submit("/login").location, "/profile")
        page = self.client.get("/profile?id=2")
        self.assertIn("one@example.org", page.text)
        self.assertNotIn("two@example.org", page.text)
        self.assertEqual(self.submit("/logout").location, "/login")
        self.assertEqual(self.client.get("/profile").location, "/login")

    def test_csrf(self):
        self.client.get("/login")
        for path in ("/login", "/register", "/register/captcha", "/activate", "/activate/resend", "/logout"):
            self.assertEqual(self.client.post(path).status_code, 400)
