import base64
import hashlib
import json
import re
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from joserfc import jwt
from joserfc.jwk import generate_key
from requests import Response
from werkzeug.security import generate_password_hash

from app import create_app
from google_oidc import DISCOVERY
from registration_captcha import challenge_key


class GoogleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_key("RSA", 2048, {"kid": "test-key"})
        cls.password_hash = generate_password_hash("Example1!")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "test.sqlite3"
        self.app = create_app({
            "TESTING": True, "DATABASE": self.database,
            "APP_BASE_URL": "http://127.0.0.1:5050",
            "GOOGLE_CLIENT_ID": "test-client", "GOOGLE_CLIENT_SECRET": "test-secret",
            "SMTP_HOST": "", "SMTP_USERNAME": "", "MAIL_FROM": "",
            "OUTBOX": Path(directory.name) / "outbox",
        })
        self.client = self.app.test_client()
        self.signing_key = self.key
        self.claims = {}
        mock = patch("requests.sessions.Session.send", side_effect=self.provider)
        mock.start()
        self.addCleanup(mock.stop)

    def provider(self, request, **kwargs):
        # Only the HTTP transport is mocked. Authlib handles the real OIDC exchange.
        if request.url == DISCOVERY:
            body = {
                "issuer": "https://accounts.google.com",
                "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                "token_endpoint": "https://provider.example/token",
                "jwks_uri": "https://provider.example/keys",
                "id_token_signing_alg_values_supported": ["RS256"],
            }
        elif request.url == "https://provider.example/keys":
            body = {"keys": [self.key.as_dict(private=False)]}
        elif request.url == "https://provider.example/token":
            self.assertEqual(request.method, "POST")
            verifier = parse_qs(request.body)["code_verifier"][0]
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            self.assertEqual(challenge.rstrip(b"=").decode(), self.params["code_challenge"][0])
            now = int(time.time())
            claims = {
                "sub": "google-user", "email": "one@example.org", "email_verified": True,
                "iss": "https://accounts.google.com", "aud": "test-client",
                "exp": now + 300, "iat": now, "nonce": self.params["nonce"][0], **self.claims,
            }
            token = jwt.encode({"alg": "RS256", "kid": "test-key"}, claims, self.signing_key)
            body = {"access_token": "mock-access", "token_type": "Bearer", "id_token": token}
        else:
            self.fail(f"Unexpected provider endpoint: {request.url}")
        response = Response()
        response.status_code = 200
        response._content = json.dumps(body).encode()
        return response

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.database)) as db, db:
            return db.execute(statement, args).fetchall()

    def post(self, path, **data):
        self.client.get("/login")
        with self.client.session_transaction() as session:
            data["csrf"] = session["csrf"]
        return self.client.post(path, data=data)

    def start(self, action="login"):
        response = self.post("/auth/google", action=action)
        url = urlsplit(response.location)
        self.assertEqual(url.hostname, "accounts.google.com")
        self.params = parse_qs(url.query)
        self.assertEqual(self.params["redirect_uri"], ["http://127.0.0.1:5050/auth/google/callback"])
        self.assertEqual(self.params["code_challenge_method"], ["S256"])
        self.assertEqual(set(self.params["scope"][0].split()), {"openid", "email"})
        return self.params["state"][0]

    def callback(self, state):
        return self.client.get("/auth/google/callback", query_string={"code": "example", "state": state})

    def account(self, sub="google-user"):
        self.sql(
            "INSERT INTO users (email, password_hash, google_sub, activated_at) VALUES (?, ?, ?, 1)",
            ("one@example.org", self.password_hash, sub),
        )

    def test_new_account_requires_captcha_and_reuses_google_identity(self):
        self.assertEqual(self.callback(self.start()).location, "/auth/google/register")
        page = self.post("/auth/google/register", captcha="00000")
        self.assertIn("Код CAPTCHA", page.text)
        self.assertFalse(self.sql("SELECT id FROM users"))
        captcha_id = re.search('name="captcha_id" value="([^"]+)"', page.text)[1]
        with self.client.session_transaction() as session:
            key = challenge_key(session["csrf"], captcha_id)
        answer = self.sql("SELECT answer FROM registration_captchas WHERE challenge_key=?", (key,))[0][0]
        response = self.post("/auth/google/register", captcha_id=captcha_id, captcha=answer, role="admin")
        self.assertEqual(response.location, "/profile")
        self.assertIn("Google підключено", self.client.get("/profile").text)
        self.post("/logout")
        self.assertEqual(self.callback(self.start()).location, "/profile")
        self.assertEqual(self.sql("SELECT role, google_sub, activated_at IS NOT NULL FROM users"),
                         [("user", "google-user", 1)])
        self.assertEqual(self.sql("SELECT method, result FROM login_attempts"), [("google", "success")] * 2)
        with self.client.session_transaction() as session:
            self.assertNotIn("mock-access", str(session))
            self.assertNotIn("id_token", str(session))

    def test_same_email_requires_explicit_link(self):
        self.account(None)
        self.assertEqual(self.callback(self.start()).location, "/login")
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.post("/login", email="one@example.org", password="Example1!")
        self.claims = {"email": "other@example.org"}
        self.callback(self.start("link"))
        self.assertEqual(self.sql("SELECT google_sub FROM users"), [(None,)])
        self.claims = {}
        self.callback(self.start("link"))
        self.post("/logout")
        self.assertEqual(self.callback(self.start()).location, "/profile")

    def test_existing_account_keeps_2fa_and_blocking(self):
        self.account()
        self.sql("UPDATE users SET blocked=1")
        self.assertEqual(self.callback(self.start()).status_code, 403)
        self.sql("UPDATE users SET blocked=0, two_factor_enabled=1")
        for _ in range(5):
            self.sql("INSERT INTO login_failures VALUES (?, ?)", ("one@example.org", int(time.time())))
        self.assertEqual(self.callback(self.start()).status_code, 429)
        self.sql("DELETE FROM login_failures")
        with patch("two_factor.secrets.randbelow", return_value=41):
            self.assertEqual(self.callback(self.start()).location, "/2fa")
        self.assertEqual(self.client.get("/profile").location, "/login")
        self.assertEqual(self.post("/2fa", code="000041").location, "/profile")
        self.assertEqual(self.sql("SELECT result FROM login_attempts ORDER BY id"),
                         [("blocked",), ("locked",), ("success",)])

    def test_reject_bad_state_unverified_email_or_invalid_token(self):
        self.account()
        self.start()
        self.callback("wrong-state")
        self.assertEqual(self.client.get("/profile").location, "/login")
        for claims in ({"email_verified": False}, {"aud": "other-client"}, {"iss": "https://other.example"},
                       {"nonce": "other"}, {"exp": 10}):
            with self.subTest(claims=claims), self.assertLogs(level="WARNING"):
                self.claims = claims
                self.callback(self.start())
                self.assertEqual(self.client.get("/profile").location, "/login")
        self.claims = {}
        self.signing_key = generate_key("RSA", 2048, {"kid": "test-key"})
        with self.assertLogs(level="WARNING"):
            self.callback(self.start())
        self.assertEqual(self.client.get("/profile").location, "/login")

    def test_csrf_cancellation_and_missing_configuration(self):
        self.assertEqual(self.client.post("/auth/google").status_code, 400)
        state = self.start()
        self.client.get("/auth/google/callback", query_string={"error": "access_denied", "state": state})
        self.callback(state)
        self.assertFalse(self.sql("SELECT id FROM users"))
        self.app.config["GOOGLE_ENABLED"] = False
        self.assertEqual(self.post("/auth/google").location, "/")
        self.assertIn("ще не налаштовано", self.client.get("/login").text)
