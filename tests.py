"""
tests.py — Integration test suite for the Secure API.

Covers all 6 implementation tasks:
    Task 1: Secure password storage (bcrypt, no plain-text)
    Task 2: JWT issuance on login
    Task 3: Token validation middleware
    Task 4: Role-Based Routing (profile vs delete)
    Task 5: Token revocation (blacklist)
    Task 6: Security log written on unauthorized access

Run with:
    python tests.py
"""

import os
import sys
import json
import time
import unittest
import tempfile

# ── Isolate the database so tests don't touch the real DB ─────────────────────
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["DB_PATH_OVERRIDE"] = _tmp_db.name   # read by database.py if set

# Patch database path BEFORE importing the app
import database as _db_module
_db_module.DB_PATH = _tmp_db.name

from app import create_app


class SecureAPITests(unittest.TestCase):

    # ── Setup / teardown ──────────────────────────────────────────────────────

    @classmethod
    def setUpClass(cls):
        cls.app = create_app({
            "TESTING":          True,
            "BCRYPT_LOG_ROUNDS": 4,    # low rounds for fast tests
        })
        cls.client = cls.app.test_client()

        # Seed an admin and a regular user
        cls._register("admin_user", "AdminPass1!", "admin")
        cls._register("regular_user", "UserPass1!", "user")

    @classmethod
    def tearDownClass(cls):
        import gc
        gc.collect()   # SQLite bağlantılarının kapanmasını zorla
        try:
            os.unlink(_tmp_db.name)
        except PermissionError:
            pass       # Windows bazen dosyayı kilitli tutar — görmezden gel

    @classmethod
    def _register(cls, username, password, role="user"):
        return cls.client.post(
            "/register",
            json={"username": username, "password": password, "role": role},
        )

    def _login(self, username, password):
        r = self.client.post("/login", json={"username": username, "password": password})
        return r, json.loads(r.data).get("access_token")

    def _auth_header(self, token):
        return {"Authorization": f"Bearer {token}"}

    # ─────────────────────────────────────────────────────────────────────────
    # Task 1: Secure password storage
    # ─────────────────────────────────────────────────────────────────────────

    def test_01_password_not_stored_in_plain_text(self):
        """Stored hash must not equal the original plain-text password."""
        from database import get_user_by_username
        user = get_user_by_username("regular_user")
        self.assertIsNotNone(user)
        self.assertNotEqual(user["password"], "UserPass1!",
                            "Plain-text password must never be stored")
        self.assertTrue(user["password"].startswith("$2b$"),
                        "Password should be a bcrypt hash")

    def test_01b_duplicate_registration_rejected(self):
        r = self._register("regular_user", "AnotherPass1!")
        self.assertEqual(r.status_code, 409)

    def test_01c_weak_password_rejected(self):
        r = self._register("weakpw_user", "short")
        self.assertEqual(r.status_code, 422)

    # ─────────────────────────────────────────────────────────────────────────
    # Task 2: JWT issuance
    # ─────────────────────────────────────────────────────────────────────────

    def test_02_login_returns_jwt(self):
        r, token = self._login("regular_user", "UserPass1!")
        self.assertEqual(r.status_code, 200)
        self.assertIsNotNone(token)

    def test_02b_jwt_contains_correct_claims(self):
        import jwt as pyjwt
        from auth import SECRET_KEY, ALGORITHM
        _, token = self._login("admin_user", "AdminPass1!")
        payload  = pyjwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        self.assertEqual(payload["sub"],  "admin_user")
        self.assertEqual(payload["role"], "admin")
        self.assertIn("jti", payload)
        self.assertIn("exp", payload)

    def test_02c_wrong_password_rejected(self):
        r, _ = self._login("regular_user", "WrongPassword!")
        self.assertEqual(r.status_code, 401)

    def test_02d_unknown_user_rejected(self):
        r, _ = self._login("nobody", "Whatever1!")
        self.assertEqual(r.status_code, 401)

    # ─────────────────────────────────────────────────────────────────────────
    # Task 3: Token validation middleware
    # ─────────────────────────────────────────────────────────────────────────

    def test_03_no_token_blocked(self):
        r = self.client.get("/profile")
        self.assertEqual(r.status_code, 401)

    def test_03b_malformed_token_blocked(self):
        r = self.client.get("/profile", headers={"Authorization": "Bearer not.a.token"})
        self.assertEqual(r.status_code, 401)

    def test_03c_valid_token_accepted(self):
        _, token = self._login("regular_user", "UserPass1!")
        r = self.client.get("/profile", headers=self._auth_header(token))
        self.assertEqual(r.status_code, 200)

    # ─────────────────────────────────────────────────────────────────────────
    # Task 4: Role-Based Routing
    # ─────────────────────────────────────────────────────────────────────────

    def test_04_profile_accessible_by_user(self):
        _, token = self._login("regular_user", "UserPass1!")
        r = self.client.get("/profile", headers=self._auth_header(token))
        self.assertEqual(r.status_code, 200)
        data = json.loads(r.data)
        self.assertEqual(data["profile"]["username"], "regular_user")

    def test_04b_profile_accessible_by_admin(self):
        _, token = self._login("admin_user", "AdminPass1!")
        r = self.client.get("/profile", headers=self._auth_header(token))
        self.assertEqual(r.status_code, 200)

    def test_04c_delete_blocked_for_regular_user(self):
        """A regular user must NOT be able to delete any user."""
        _, token = self._login("regular_user", "UserPass1!")
        r = self.client.delete("/user/999", headers=self._auth_header(token))
        self.assertEqual(r.status_code, 403,
                         "Regular users must receive 403 on admin-only routes")

    def test_04d_delete_allowed_for_admin(self):
        """Admin can delete another user."""
        # Create a throwaway user
        self._register("throwaway", "ThrowAway1!", "user")
        from database import get_user_by_username
        victim_id = get_user_by_username("throwaway")["id"]

        _, token = self._login("admin_user", "AdminPass1!")
        r = self.client.delete(f"/user/{victim_id}", headers=self._auth_header(token))
        self.assertEqual(r.status_code, 200)

    def test_04e_delete_nonexistent_user_returns_404(self):
        _, token = self._login("admin_user", "AdminPass1!")
        r = self.client.delete("/user/99999", headers=self._auth_header(token))
        self.assertEqual(r.status_code, 404)

    def test_04f_admin_cannot_self_delete(self):
        from database import get_user_by_username
        admin_id = get_user_by_username("admin_user")["id"]
        _, token  = self._login("admin_user", "AdminPass1!")
        r = self.client.delete(f"/user/{admin_id}", headers=self._auth_header(token))
        self.assertEqual(r.status_code, 403)

    # ─────────────────────────────────────────────────────────────────────────
    # Task 5: Token revocation (blacklisting)
    # ─────────────────────────────────────────────────────────────────────────

    def test_05_logout_revokes_token(self):
        _, token = self._login("regular_user", "UserPass1!")

        # Token works before logout
        r1 = self.client.get("/profile", headers=self._auth_header(token))
        self.assertEqual(r1.status_code, 200)

        # Logout
        r_logout = self.client.post("/logout", headers=self._auth_header(token))
        self.assertEqual(r_logout.status_code, 200)

        # Same token must now be rejected
        r2 = self.client.get("/profile", headers=self._auth_header(token))
        self.assertEqual(r2.status_code, 401,
                         "Revoked token should be rejected even before natural expiry")

    def test_05b_new_token_valid_after_logout(self):
        """After logout, a fresh login produces a new working token."""
        _, old_token = self._login("regular_user", "UserPass1!")
        self.client.post("/logout", headers=self._auth_header(old_token))

        _, new_token = self._login("regular_user", "UserPass1!")
        r = self.client.get("/profile", headers=self._auth_header(new_token))
        self.assertEqual(r.status_code, 200)

    # ─────────────────────────────────────────────────────────────────────────
    # Task 6: Defensive logging
    # ─────────────────────────────────────────────────────────────────────────

    def test_06_unauthorized_access_logged(self):
        """A failed auth attempt must produce a line in security.log."""
        log_path = os.path.join(os.path.dirname(__file__), "logs", "security.log")

        # Make an unauthenticated request
        self.client.get("/profile")

        self.assertTrue(os.path.exists(log_path),
                        "security.log should be created on first unauthorised request")
        with open(log_path) as f:
            content = f.read()
        self.assertIn("UNAUTHORIZED", content,
                      "Log must contain the UNAUTHORIZED label")


if __name__ == "__main__":
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(unittest.TestLoader().loadTestsFromTestCase(SecureAPITests))
    sys.exit(0 if result.wasSuccessful() else 1)
