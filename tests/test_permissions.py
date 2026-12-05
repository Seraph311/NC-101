import tempfile
import unittest
from pathlib import Path

import app as app_module
import db


class ShopSharePermissionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_database = db.DATABASE
        self.original_storage = app_module.STORAGE_DIR
        db.DATABASE = Path(self.temp_dir.name) / "test.db"
        app_module.STORAGE_DIR = Path(self.temp_dir.name) / "storage"
        for folder in ("admin", "staff", "public"):
            (app_module.STORAGE_DIR / folder).mkdir(parents=True)

        db.init_db()
        app_module.app.config.update(TESTING=True, SECRET_KEY="test-secret")
        self.client = app_module.app.test_client()

    def tearDown(self):
        db.DATABASE = self.original_database
        app_module.STORAGE_DIR = self.original_storage
        self.temp_dir.cleanup()

    def login(self, username, password="ChangeMe123!"):
        return self.client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=False,
        )

    def test_guest_cannot_access_admin_or_staff_folders(self):
        self.assertEqual(self.login("guest1").status_code, 302)
        self.assertEqual(self.client.get("/browse/public").status_code, 200)

        for folder in ("admin", "staff"):
            with self.subTest(folder=folder):
                self.assertEqual(
                    self.client.get(f"/browse/{folder}").status_code, 403
                )

    def test_staff_cannot_open_user_management(self):
        self.assertEqual(self.login("staff1").status_code, 302)
        self.assertEqual(self.client.get("/users").status_code, 403)

    def test_wrong_password_is_rejected(self):
        response = self.login("admin", "not-the-password")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Invalid username or password.", response.data)
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_five_failed_logins_lock_account(self):
        for attempt in range(5):
            with self.subTest(attempt=attempt + 1):
                self.assertEqual(
                    self.login("admin", "wrong-password").status_code, 200
                )

        user = db.get_user_by_username("admin")
        self.assertEqual(user["failed_attempts"], 5)
        self.assertIsNotNone(user["locked_until"])

        locked_response = self.login("admin", "ChangeMe123!")
        self.assertEqual(locked_response.status_code, 200)
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_path_traversal_cannot_read_outside_storage(self):
        outside_file = Path(self.temp_dir.name) / "outside-secret.txt"
        outside_file.write_text("not for download", encoding="utf-8")
        self.assertEqual(self.login("guest1").status_code, 302)

        response = self.client.get(
            "/download/public/%2e%2e%2f..%2foutside-secret.txt"
        )
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(b"not for download", response.data)
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "not for download")


if __name__ == "__main__":
    unittest.main()
