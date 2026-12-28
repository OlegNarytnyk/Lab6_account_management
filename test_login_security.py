import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app import create_app


class LoginSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = generate_password_hash("TestPass1!")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "test.sqlite3"
        self.app = create_app({"TESTING": True, "DATABASE": self.database, "SMTP_HOST": ""})
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executemany(
                "INSERT INTO users (email, password_hash, activated_at) VALUES (?, ?, ?)",
                [("admin@example.org", self.password_hash, 10),
                 ("one@example.org", self.password_hash, None)],
            )
        self.client = self.app.test_client()
        self.admin = self.app.test_client()

    def post(self, client, path, ip="127.0.0.1", **data):
        client.get("/login")
        with client.session_transaction() as session:
            data["csrf"] = session["csrf"]
        return client.post(path, data=data, environ_base={"REMOTE_ADDR": ip})

    def login(self, email="one@example.org", password="TestPass1!", ip="127.0.0.1"):
        return self.post(self.client, "/login", ip=ip, email=email, password=password)

    def sign_in_admin(self):
        runner = self.app.test_cli_runner()
        result = runner.invoke(args=["make-admin", "admin@example.org"])
        self.assertEqual(result.exit_code, 0, result.output)
        response = self.post(self.admin, "/login", email="admin@example.org", password="TestPass1!")
        self.assertEqual(response.location, "/profile")

    def test_lock_across_ips_expires_without_extension(self):
        with patch("login_security.time") as clock:
            clock.time.return_value = 1000
            for i in range(4):
                response = self.login(email=" ONE@example.org ", password="wrong", ip=f"192.0.2.{i}")
                self.assertEqual(response.status_code, 200)
            clock.time.return_value = 1100
            limited = self.login(password="wrong")
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.headers["Retry-After"], "900")
            clock.time.return_value = 1950
            self.assertEqual(self.login("other@example.org").status_code, 200)
            retry = self.login()
            self.assertEqual(retry.status_code, 429)
            self.assertEqual(retry.headers["Retry-After"], "50")
            self.assertEqual(self.client.get("/profile").location, "/login")
            clock.time.return_value = 2000
            self.assertEqual(self.login().location, "/profile")

    def test_reset_after_success_or_elapsed_window(self):
        with patch("login_security.time") as clock:
            clock.time.return_value = 1000
            for _ in range(4):
                self.login(password="wrong")
            clock.time.return_value = 1900
            for _ in range(4):
                self.assertEqual(self.login(password="wrong").status_code, 200)
            self.assertEqual(self.login().location, "/profile")
            self.post(self.client, "/logout")
            self.assertEqual(self.login(password="wrong").status_code, 200)

    def test_admin_permissions_and_csrf(self):
        self.assertEqual(self.client.get("/admin").location, "/login")
        self.login()
        self.assertEqual(self.client.get("/admin?tab=journal").status_code, 403)
        self.assertEqual(self.post(self.client, "/admin/users/1/block").status_code, 403)
        self.assertNotIn("Адміністрування", self.client.get("/profile").text)
        runner = self.app.test_cli_runner()
        self.assertNotEqual(runner.invoke(args=["make-admin", "one@example.org"]).exit_code, 0)
        self.sign_in_admin()
        self.assertEqual(self.admin.post("/admin/users/2/block").status_code, 400)
        self.assertEqual(self.post(self.admin, "/admin/users/1/block").status_code, 403)
        self.assertEqual(self.post(self.admin, "/admin/users/999/block").status_code, 404)

    def test_block_revokes_even_an_unused_session(self):
        self.sign_in_admin()
        self.login()
        other = self.app.test_client()
        self.post(other, "/login", email="one@example.org", password="TestPass1!")
        self.assertEqual(self.post(self.admin, "/admin/users/2/block").status_code, 302)
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.assertEqual(self.login().status_code, 403)
        self.assertIn("Заблоковано", self.admin.get("/admin").text)
        self.post(self.admin, "/admin/users/2/unblock")
        self.assertEqual(other.get("/profile").location, "/login")
        self.assertEqual(self.login().location, "/profile")

    def test_admin_can_clear_temporary_lock_without_erasing_journal(self):
        self.sign_in_admin()
        for _ in range(5):
            self.login(password="wrong")
        users = self.admin.get("/admin").text
        self.assertIn("Розблокувати", users)
        self.assertIn("one@example.org", users)
        self.post(self.admin, "/admin/users/2/unblock")
        self.assertEqual(self.login().location, "/profile")
        self.login("someone@example.org")
        journal = self.admin.get("/admin?tab=journal&q=one@example.org&exact=1").text
        self.assertNotIn("someone@example.org", journal)
        self.assertIn("Знайдено записів: 6", journal)
        self.assertIn("Перевищено ліміт", journal)
        self.assertIn("Успішний вхід", journal)

    def test_journal_tracks_unknown_email_and_paginates(self):
        self.sign_in_admin()
        for _ in range(21):
            self.login("missing@example.org", password="never-store-me", ip="192.0.2.10")
        journal = self.admin.get("/admin?tab=journal&q=missing").text
        self.assertIn("Знайдено записів: 21", journal)
        self.assertIn("192.0.2.10", journal)
        self.assertIn("Тимчасове блокування", journal)
        self.assertNotIn("admin@example.org", journal)
        self.assertNotIn("never-store-me", journal)
        self.assertIn("2 / 2", self.admin.get("/admin?tab=journal&q=missing&page=2").text)
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT * FROM login_attempts").fetchall()
        self.assertNotIn("never-store-me", str(rows))
