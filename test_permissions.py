import sqlite3
import unittest
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import db
import permissions


class PermissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp_dir = TemporaryDirectory()
        cls.addClassCleanup(temp_dir.cleanup)
        test_path = Path(temp_dir.name) / "rbac-test.db"

        with patch.object(db, "DB_PATH", test_path), redirect_stdout(StringIO()):
            db.initialize_database()

        with closing(sqlite3.connect(test_path)) as connection, connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.executemany(
                """
                INSERT INTO users (username, password_hash, role_name)
                VALUES (?, ?, ?)
                """,
                [
                    ("admin", "unused-by-permission-tests", "Admin"),
                    ("manager", "unused-by-permission-tests", "Manager"),
                    ("employee", "unused-by-permission-tests", "Employee"),
                ],
            )

        db_path_patch = patch.object(permissions, "DB_PATH", test_path)
        db_path_patch.start()
        cls.addClassCleanup(db_path_patch.stop)

    def test_starting_permissions(self):
        cases = [
            ("employee", "read", True),
            ("employee", "write", False),
            ("employee", "delete", False),
            ("manager", "write", True),
            ("manager", "delete", False),
            ("admin", "delete", True),
            ("admin", "manage_users", False),
        ]

        for username, permission, expected in cases:
            with self.subTest(username=username, permission=permission):
                self.assertEqual(
                    permissions.has_file_permission(username, permission),
                    expected,
                )

    def test_resource_permissions(self):
        cases = [
            ("employee", "handbook.txt", "read", True),
            ("employee", "manager-notes.txt", "read", False),
            ("employee", "handbook.txt", "write", False),
            ("manager", "manager-notes.txt", "write", True),
            ("admin", "missing.txt", "read", False),
        ]

        for username, resource, permission, expected in cases:
            with self.subTest(
                username=username, resource=resource, permission=permission
            ):
                self.assertEqual(
                    permissions.can_access_resource(username, resource, permission),
                    expected,
                )

    def test_signed_out_user_is_denied(self):
        self.assertFalse(permissions.has_file_permission(None, "read"))
        self.assertFalse(
            permissions.can_access_resource(None, "handbook.txt", "read")
        )

    def test_unknown_username_is_denied(self):
        self.assertFalse(permissions.has_file_permission("missing-user", "read"))
        self.assertFalse(
            permissions.can_access_resource("missing-user", "handbook.txt", "read")
        )

    def test_legacy_numeric_id_is_denied(self):
        self.assertFalse(permissions.has_file_permission(1, "read"))
        self.assertFalse(
            permissions.can_access_resource(1, "handbook.txt", "read")
        )


if __name__ == "__main__":
    unittest.main()
