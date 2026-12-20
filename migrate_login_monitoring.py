import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import audit_log
from db import DB_PATH


def migrate(db: sqlite3.Connection) -> None:
    """Add login-monitoring storage without rewriting accounts or audit rows."""
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("BEGIN IMMEDIATE")

    try:
        columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
        if not {"username", "password_hash", "role_name"} <= columns:
            raise RuntimeError("Expected the username-based users schema.")

        if "locked_at" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN locked_at INTEGER")

        if "failed_count" not in columns:
            db.execute("""
                ALTER TABLE users ADD COLUMN failed_count INTEGER NOT NULL DEFAULT 0
                CHECK (
                    (locked_at IS NULL AND failed_count BETWEEN 0 AND 4)
                    OR (locked_at IS NOT NULL AND failed_count = 5)
                )
            """)

        if "session_version" not in columns:
            db.execute("""
                ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0
                CHECK (session_version >= 0)
            """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS failed_login_attempts (
                id INTEGER PRIMARY KEY,
                attempted_username TEXT NOT NULL
                    CHECK (length(attempted_username) <= 128),
                account_username TEXT REFERENCES users(username),
                attempted_at INTEGER NOT NULL,
                result TEXT NOT NULL CHECK (
                    result IN ('bad_password', 'unknown_user', 'locked', 'throttled')
                )
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS failed_login_attempts_account_time
            ON failed_login_attempts (account_username, attempted_at)
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS successful_login_attempts (
                id INTEGER PRIMARY KEY,
                attempted_username TEXT NOT NULL
                    CHECK (length(attempted_username) <= 128),
                account_username TEXT NOT NULL REFERENCES users(username),
                attempted_at INTEGER NOT NULL
            )
        """)

        db.execute("""
            CREATE VIEW IF NOT EXISTS monitored_login_attempts AS
            SELECT id, attempted_username, account_username, attempted_at,
                   result, 0 AS is_success
            FROM failed_login_attempts
            UNION ALL
            SELECT id, attempted_username, account_username, attempted_at,
                   'success' AS result, 1 AS is_success
            FROM successful_login_attempts
        """)


        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Foreign-key violations found; migration rolled back.")

        db.commit()
    except Exception:
        db.rollback()
        raise


def snapshot(db: sqlite3.Connection) -> tuple:
    """Compare existing data without printing usernames or password hashes."""
    queries = (
        "SELECT username, password_hash, role_name FROM users ORDER BY username",
        "SELECT * FROM role_permissions ORDER BY 1, 2",
        "SELECT * FROM resource_acl ORDER BY 1, 2, 3",
        "SELECT * FROM login_attempts ORDER BY username",
        "SELECT * FROM audit_events ORDER BY id",
    )
    return tuple(db.execute(query).fetchall() for query in queries)


def rehearse() -> None:
    source = Path(DB_PATH).resolve(strict=True)

    with TemporaryDirectory() as folder:
        rehearsal = Path(folder) / "login-migration.db"

        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as live:
            with closing(sqlite3.connect(rehearsal)) as copy:
                live.backup(copy)

        with patch.object(audit_log, "DB_PATH", rehearsal):
            if not audit_log.verify_log():
                raise RuntimeError("The copied audit chain did not verify before migration.")

            with closing(sqlite3.connect(rehearsal)) as db:
                before = snapshot(db)
                migrate(db)
                migrate(db)  # Confirm it is safe to run twice.

                if snapshot(db) != before:
                    raise RuntimeError("Existing account, ACL, lockout, or audit data changed.")

                if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise RuntimeError("The migrated copy failed SQLite's integrity check.")

                if db.execute("""
                    SELECT 1 FROM users
                    WHERE failed_count != 0 OR locked_at IS NOT NULL OR session_version != 0
                    LIMIT 1
                """).fetchone():
                    raise RuntimeError("Unexpected initial account state.")

            if not audit_log.verify_log():
                raise RuntimeError("The copied audit chain did not verify after migration.")

    print("PASS: Login migration ran twice on a copy; live database unchanged.")


if __name__ == "__main__":
    rehearse()
