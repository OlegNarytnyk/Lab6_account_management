import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import check_password_hash

from app import create_app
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
        for path in ("/login", "/register", "/register/captcha", "/logout"):
            self.assertEqual(self.client.post(path).status_code, 400)
