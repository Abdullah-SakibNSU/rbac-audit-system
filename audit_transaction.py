import sqlite3
from datetime import datetime, timezone

from audit_log import FIRST_HASH, entry_hash


def append_audit_event(
    db: sqlite3.Connection,
    actor: str | None,
    resource: str,
    outcome: str,
    action: str,
) -> int:
    """Append an event within the caller's BEGIN IMMEDIATE transaction."""
    if not db.in_transaction:
        raise RuntimeError("Start a write transaction before appending an audit event.")

    last = db.execute(
        "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    previous_hash = last[0] if last else FIRST_HASH
    timestamp = datetime.now(timezone.utc).isoformat()
    digest = entry_hash(timestamp, actor, resource, outcome, previous_hash, action)

    cursor = db.execute(
        """
        INSERT INTO audit_events
            (timestamp, user_id, resource, outcome, previous_hash, entry_hash, action)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (timestamp, actor, resource, outcome, previous_hash, digest, action),
    )
    return cursor.lastrowid
