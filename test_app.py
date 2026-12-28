import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from werkzeug.security import check_password_hash

from app import create_app


class AccountTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "test.sqlite3"
        self.client = create_app({"TESTING": True, "DATABASE": self.database}).test_client()

    def submit(self, path, email="one@example.org", password="Пароль1!"):
        page = self.client.get("/profile" if path == "/logout" else path)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text)[1]
        return self.client.post(path, data=dict(email=email, password=password, csrf=csrf))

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
        for path in ("/login", "/register", "/logout"):
            self.assertEqual(self.client.post(path).status_code, 400)
