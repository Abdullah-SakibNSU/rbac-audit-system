import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from db import DB_PATH


FIRST_HASH = "0" * 64


def entry_hash(timestamp, user_id, resource, outcome, previous_hash, action="read"):
    data = json.dumps(
        [timestamp, user_id, action, resource, outcome, previous_hash],
        separators=(",", ":"),
    )
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def log_event(user_id, resource, outcome, action):
    with closing(sqlite3.connect(DB_PATH)) as db, db:
        # Lock writes before reading the last hash so concurrent requests
        # cannot append using the same previous hash.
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
                action TEXT NOT NULL DEFAULT 'read'
            )
        """)

        # Upgrade an older audit table without changing its existing hashes.
        columns = {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}
        if "action" not in columns:
            db.execute("""
                ALTER TABLE audit_events
                ADD COLUMN action TEXT NOT NULL DEFAULT 'read'
            """)

        last = db.execute(
            "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()

        previous_hash = last[0] if last else FIRST_HASH
        timestamp = datetime.now(timezone.utc).isoformat()
        digest = entry_hash(
            timestamp, user_id, resource, outcome, previous_hash, action
        )

        db.execute(
            """
            INSERT INTO audit_events (
                timestamp, user_id, resource, outcome,
                previous_hash, entry_hash, action
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, user_id, resource, outcome, previous_hash, digest, action),
        )


def log_read(user_id, resource, outcome):
    log_event(user_id, resource, outcome, "read")


def log_write(user_id, resource, outcome):
    log_event(user_id, resource, outcome, "write")


def log_delete(user_id, resource, outcome):
    log_event(user_id, resource, outcome, "delete")


def verify_log(emit=print):
    with closing(sqlite3.connect(DB_PATH)) as db:
        table_exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'"
        ).fetchone()

        if not table_exists:
            emit("No audit log yet. Try opening a protected file first.")
            return False

        # Older audit tables contain only read events.
        columns = {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}
        action_column = "action" if "action" in columns else "'read'"

        rows = db.execute(f"""
            SELECT id, timestamp, user_id, resource, outcome,
                   previous_hash, entry_hash, {action_column}
            FROM audit_events
            ORDER BY id
        """).fetchall()

        if not rows:
            emit("No audit entries to verify.")
            return False

        expected_previous = FIRST_HASH

        for event_id, timestamp, user_id, resource, outcome, previous, stored, action in rows:
            expected = entry_hash(
                timestamp, user_id, resource, outcome, expected_previous, action
            )
            if previous != expected_previous or stored != expected:
                emit(f"Integrity check failed at audit entry #{event_id}.")
                return False
            expected_previous = stored

        # Look up usernames only for display, after verifying the stored records.
        usernames = dict(db.execute("SELECT id, username FROM users"))

    for event_id, timestamp, user_id, resource, outcome, _, _, action in rows:
        actor = "Guest" if user_id is None else usernames.get(user_id, "Unknown user")
        emit(f"#{event_id} {timestamp} user={actor} {action} {resource!r}: {outcome}")

    emit(f"Verified {len(rows)} audit entries.")
    return True


if __name__ == "__main__":
    raise SystemExit(0 if verify_log() else 1)
