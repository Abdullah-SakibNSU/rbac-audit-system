import sqlite3
from contextlib import closing
from getpass import getpass
from time import time

from werkzeug.security import check_password_hash, generate_password_hash

from db import DB_PATH


MAX_FAILED_ATTEMPTS = 5
ATTEMPT_WINDOW_SECONDS = 15 * 60
LOCKOUT_SECONDS = 15 * 60

# Perform a password check for unknown and locked accounts too.
DUMMY_PASSWORD_HASH = generate_password_hash("rolepilot-unused-password")


def authenticate(username, password):
    with closing(sqlite3.connect(DB_PATH)) as db, db:
        # Serialize the check and update so simultaneous failures aren't lost.
        db.execute("BEGIN IMMEDIATE")
        db.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                username TEXT NOT NULL PRIMARY KEY,
                failed_count INTEGER NOT NULL,
                window_ends_at INTEGER NOT NULL,
                locked_until INTEGER NOT NULL
            )
        """)

        user = db.execute(
            "SELECT username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user is None:
            check_password_hash(DUMMY_PASSWORD_HASH, password)
            return None

        stored_username, stored_hash = user
        now = int(time())

        state = db.execute(
            """
            SELECT failed_count, window_ends_at, locked_until
            FROM login_attempts
            WHERE username = ?
            """,
            (stored_username,),
        ).fetchone()

        if state is not None and state[2] > now:
            check_password_hash(DUMMY_PASSWORD_HASH, password)
            return None

        if check_password_hash(stored_hash, password):
            db.execute(
                "DELETE FROM login_attempts WHERE username = ?",
                (stored_username,),
            )
            return stored_username

        if state is None or state[2] != 0 or state[1] <= now:
            failed_count = 1
            window_ends_at = now + ATTEMPT_WINDOW_SECONDS
        else:
            failed_count = state[0] + 1
            window_ends_at = state[1]

        locked_until = (
            now + LOCKOUT_SECONDS if failed_count >= MAX_FAILED_ATTEMPTS else 0
        )

        db.execute(
            """
            INSERT INTO login_attempts
                (username, failed_count, window_ends_at, locked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                failed_count = excluded.failed_count,
                window_ends_at = excluded.window_ends_at,
                locked_until = excluded.locked_until
            """,
            (stored_username, failed_count, window_ends_at, locked_until),
        )
        return None


if __name__ == "__main__":
    username = input("Username: ").strip()
    password = getpass("Password: ")

    if authenticate(username, password) is not None:
        print("Login accepted.")
    else:
        print("Invalid username or password.")
