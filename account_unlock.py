import sqlite3
from contextlib import closing
from enum import Enum
from pathlib import Path

from audit_transaction import append_audit_event
from authorization import can_unlock_account


class UnlockResult(Enum):
    UNLOCKED = "unlocked"
    FORBIDDEN = "forbidden"
    NOT_FOUND = "not_found"
    ALREADY_UNLOCKED = "already_unlocked"


def unlock_account(
    db_path: Path,
    actor: str,
    session_version: int,
    target: str,
) -> UnlockResult:
    with closing(sqlite3.connect(db_path)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        with db:
            db.execute("BEGIN IMMEDIATE")

            # Authorize before revealing whether the target exists.
            if not can_unlock_account(db, actor, session_version):
                return UnlockResult.FORBIDDEN

            row = db.execute(
                "SELECT locked_at FROM users WHERE username = ?",
                (target,),
            ).fetchone()

            if row is None:
                return UnlockResult.NOT_FOUND
            if row[0] is None:
                return UnlockResult.ALREADY_UNLOCKED

            db.execute(
                """
                UPDATE users
                SET locked_at = NULL,
                    failed_count = 0,
                    session_version = session_version + 1
                WHERE username = ?
                """,
                (target,),
            )

            append_audit_event(
                db,
                actor,
                f"account:{target}",
                "allowed: Admin unlocked account",
                "account.unlocked",
            )
            return UnlockResult.UNLOCKED
