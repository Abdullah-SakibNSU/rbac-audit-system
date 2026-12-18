import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from db import DB_PATH


FIRST_HASH = "0" * 64


def entry_hash(timestamp, actor, resource, outcome, previous_hash, action="read"):
    payload = json.dumps(
        [timestamp, actor, action, resource, outcome, previous_hash],
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_event(username, resource, outcome, action):
    if username is not None and (not isinstance(username, str) or not username):
        raise ValueError("Audit actor must be a username or None.")

    with closing(sqlite3.connect(DB_PATH)) as db, db:
        # Serialize appends so two requests cannot use the same previous hash.
        db.execute("BEGIN IMMEDIATE")
        db.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                user_id INTEGER,
                resource TEXT NOT NULL,
                outcome TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                action TEXT NOT NULL DEFAULT 'read',
                actor_username TEXT
            )
        """)

        columns = {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}
        if "action" not in columns:
            db.execute("""
                ALTER TABLE audit_events
                ADD COLUMN action TEXT NOT NULL DEFAULT 'read'
            """)
        if "actor_username" not in columns:
            db.execute("ALTER TABLE audit_events ADD COLUMN actor_username TEXT")

        last = db.execute(
            "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous_hash = last[0] if last else FIRST_HASH
        timestamp = datetime.now(timezone.utc).isoformat()
        digest = entry_hash(
            timestamp, username, resource, outcome, previous_hash, action
        )

        db.execute(
            """
            INSERT INTO audit_events (
                timestamp, user_id, resource, outcome,
                previous_hash, entry_hash, action, actor_username
            )
            VALUES (?, NULL, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, resource, outcome, previous_hash, digest, action, username),
        )


def log_read(username, resource, outcome):
    log_event(username, resource, outcome, "read")


def log_write(username, resource, outcome):
    log_event(username, resource, outcome, "write")


def log_delete(username, resource, outcome):
    log_event(username, resource, outcome, "delete")


def legacy_usernames(db):
    if db.execute("""
        SELECT 1 FROM sqlite_master
        WHERE type = 'table' AND name = 'legacy_audit_users'
    """).fetchone():
        return dict(db.execute("SELECT user_id, username FROM legacy_audit_users"))

    # Before migration, the original IDs are still in users.
    columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
    if {"id", "username"} <= columns:
        return dict(db.execute("SELECT id, username FROM users"))

    return {}


def verify_log(emit=print):
    with closing(sqlite3.connect(DB_PATH)) as db:
        db.execute("BEGIN")

        columns = {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}
        if not columns:
            emit("No audit log yet. Try opening a protected file first.")
            return False

        action_column = "action" if "action" in columns else "'read'"
        actor_column = "actor_username" if "actor_username" in columns else "NULL"

        rows = db.execute(f"""
            SELECT id, timestamp, user_id, resource, outcome,
                   previous_hash, entry_hash, {action_column}, {actor_column}
            FROM audit_events
            ORDER BY id
        """).fetchall()

        if not rows:
            emit("No audit entries to verify.")
            return False

        expected_previous = FIRST_HASH
        for event_id, timestamp, user_id, resource, outcome, previous, stored, action, username in rows:
            if username is not None and (
                user_id is not None or not isinstance(username, str) or not username
            ):
                emit(f"Integrity check failed at audit entry #{event_id}.")
                return False

            actor = username if username is not None else user_id
            expected = entry_hash(
                timestamp, actor, resource, outcome, expected_previous, action
            )
            if previous != expected_previous or stored != expected:
                emit(f"Integrity check failed at audit entry #{event_id}.")
                return False
            expected_previous = stored

        usernames = legacy_usernames(db)

    for event_id, timestamp, user_id, resource, outcome, _, _, action, username in rows:
        if username is not None:
            actor = username
        elif user_id is None:
            actor = "Guest"
        else:
            actor = usernames.get(user_id, "Unknown user")
        emit(f"#{event_id} {timestamp} user={actor} {action} {resource!r}: {outcome}")

    emit(f"Verified {len(rows)} audit entries.")
    return True


if __name__ == "__main__":
    raise SystemExit(0 if verify_log() else 1)
