import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from secrets import token_urlsafe

from werkzeug.security import check_password_hash, generate_password_hash

from audit_transaction import append_audit_event


MAX_USERNAME_LENGTH = 128
MAX_PASSWORD_LENGTH = 4096


@dataclass(frozen=True)
class LoginIdentity:
    username: str
    session_version: int


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return generate_password_hash(token_urlsafe(32))


def _account(db: sqlite3.Connection, username: str):
    return db.execute(
        """
        SELECT password_hash, locked_at, session_version
        FROM users
        WHERE username = ?
        """,
        (username,),
    ).fetchone()


def authenticate_monitored(
    db_path: Path,
    username: str,
    password: str,
    *,
    now: int | None = None,
    throttled: bool = False,
) -> LoginIdentity | None:
    """Return an identity on success and None for any login denial."""
    username = username.strip()
    attempted_username = username[:MAX_USERNAME_LENGTH]

    with closing(sqlite3.connect(db_path)) as db:
        db.execute("PRAGMA foreign_keys = ON")

        while True:
            before = _account(db, username) if len(username) <= MAX_USERNAME_LENGTH else None

            # Do the expensive password check before taking SQLite's write lock.
            password_ok = False
            if not throttled:
                stored_hash = (
                    before[0] if before is not None and before[1] is None
                    else _dummy_hash()
                )
                candidate = password if len(password) <= MAX_PASSWORD_LENGTH else ""
                matches = check_password_hash(stored_hash, candidate)
                password_ok = matches and len(password) <= MAX_PASSWORD_LENGTH

            with db:
                db.execute("BEGIN IMMEDIATE")
                current = (
                    _account(db, username) if len(username) <= MAX_USERNAME_LENGTH
                    else None
                )
                if current != before:
                    # A concurrent lock, unlock, or password change made
                    # the earlier check stale. Release the lock and retry.
                    continue

                timestamp = int(time.time()) if now is None else now
                known_username = username if current is not None else None

                if throttled:
                    result = "throttled"
                elif current is None:
                    result = "unknown_user"
                elif current[1] is not None:
                    result = "locked"
                elif password_ok:
                    db.execute(
                        "UPDATE users SET failed_count = 0 WHERE username = ?",
                        (username,),
                    )
                    db.execute(
                        """
                        INSERT INTO successful_login_attempts
                            (attempted_username, account_username, attempted_at)
                        VALUES (?, ?, ?)
                        """,
                        (attempted_username, username, timestamp),
                    )
                    return LoginIdentity(username, current[2])
                else:
                    result = "bad_password"
                    db.execute(
                        """
                        UPDATE users
                        SET locked_at = CASE WHEN failed_count = 4 THEN ? ELSE NULL END,
                            session_version = session_version
                                + CASE WHEN failed_count = 4 THEN 1 ELSE 0 END,
                            failed_count = failed_count + 1
                        WHERE username = ?
                        """,
                        (timestamp, username),
                    )

                    if _account(db, username)[1] is not None:
                        append_audit_event(
                            db,
                            None,
                            f"account:{username}",
                            "allowed: system locked account after five consecutive failures",
                            "account.locked",
                        )

                db.execute(
                    """
                    INSERT INTO failed_login_attempts
                        (attempted_username, account_username, attempted_at, result)
                    VALUES (?, ?, ?, ?)
                    """,
                    (attempted_username, known_username, timestamp, result),
                )
                return None
