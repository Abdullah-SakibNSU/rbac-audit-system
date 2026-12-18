import sqlite3
import unittest
from contextlib import closing

from db import DB_PATH
from permissions import can_access_resource, has_file_permission


class PermissionTests(unittest.TestCase):
    def test_starting_permissions(self):
        with closing(sqlite3.connect(DB_PATH)) as db:
            user_ids = dict(db.execute("SELECT username, id FROM users"))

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
                    has_file_permission(user_ids[username], permission),
                    expected,
                )

    def test_resource_permissions(self):
        with closing(sqlite3.connect(DB_PATH)) as db:
            user_ids = dict(db.execute("SELECT username, id FROM users"))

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
                    can_access_resource(user_ids[username], resource, permission),
                    expected,
                )

    def test_signed_out_user_is_denied(self):
        self.assertFalse(has_file_permission(None, "read"))


if __name__ == "__main__":
    unittest.main()
