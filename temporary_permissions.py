import sqlite3
from contextlib import closing, contextmanager
from enum import Enum
from pathlib import Path
from time import time

from audit_transaction import append_audit_event
from authorization import (
    TEMPORARY_FILE_PERMISSIONS,
    USER_MANAGEMENT,
    can_access_resource,
)


ALLOWED_GRANTS = TEMPORARY_FILE_PERMISSIONS
MAX_DURATION_MINUTES = 24 * 60



class GrantResult(Enum):
    GRANTED = "granted"
    FORBIDDEN = "forbidden"
    INVALID = "invalid"
    NOT_FOUND = "not_found"
    ALREADY_ACTIVE = "already_active"


class RevokeResult(Enum):
    REVOKED = "revoked"
    FORBIDDEN = "forbidden"
    INVALID = "invalid"
    NOT_FOUND = "not_found"
    ALREADY_REVOKED = "already_revoked"
    EXPIRED = "expired"


@contextmanager
def _write_transaction(db_path: Path):
    uri = Path(db_path).resolve().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def _can_manage_grants(db, actor, session_version):
    return all(
        can_access_resource(db, actor, session_version, USER_MANAGEMENT, permission)
        for permission in ("read", "write")
    )


def grant_temporary_permission(
    db_path: Path,
    actor: str,
    session_version: int,
    username: str,
    resource_name: str,
    permission: str,
    duration_minutes: int,
) -> tuple[GrantResult, int | None]:
    """Return the new grant ID on success; otherwise return None as the ID."""
    with _write_transaction(db_path) as db:
        if not _can_manage_grants(db, actor, session_version):
            return GrantResult.FORBIDDEN, None

        if (
            not isinstance(username, str)
            or not username
            or not isinstance(resource_name, str)
            or not isinstance(permission, str)
            or (resource_name, permission) not in ALLOWED_GRANTS
            or type(duration_minutes) is not int
            or not 1 <= duration_minutes <= MAX_DURATION_MINUTES
        ):
            return GrantResult.INVALID, None

        if db.execute(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        ).fetchone() is None:
            return GrantResult.NOT_FOUND, None

        granted_at = int(time())
        expires_at = granted_at + duration_minutes * 60

        if db.execute(
            """
            SELECT 1 FROM temporary_permissions
            WHERE username = ? AND resource_name = ? AND permission = ?
              AND revoked_at IS NULL AND expires_at > ?
            LIMIT 1
            """,
            (username, resource_name, permission, granted_at),
        ).fetchone() is not None:
            return GrantResult.ALREADY_ACTIVE, None

        cursor = db.execute(
            """
            INSERT INTO temporary_permissions (
                username, resource_name, permission, granted_by,
                granted_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (username, resource_name, permission, actor, granted_at, expires_at),
        )
        grant_id = cursor.lastrowid

        append_audit_event(
            db,
            actor,
            f"temporary-permission:{grant_id}",
            f"allowed: {permission} on {resource_name} for {username}; "
            f"expires_at={expires_at}",
            "permission.granted",
        )
        return GrantResult.GRANTED, grant_id


def revoke_temporary_permission(
    db_path: Path,
    actor: str,
    session_version: int,
    grant_id: int,
) -> RevokeResult:
    with _write_transaction(db_path) as db:
        if not _can_manage_grants(db, actor, session_version):
            return RevokeResult.FORBIDDEN

        if type(grant_id) is not int or not 1 <= grant_id <= 2**63 - 1:
            return RevokeResult.INVALID

        row = db.execute(
            """
            SELECT granted_at, expires_at, revoked_at
            FROM temporary_permissions
            WHERE id = ?
            """,
            (grant_id,),
        ).fetchone()

        if row is None:
            return RevokeResult.NOT_FOUND

        granted_at, expires_at, revoked_at = row
        if revoked_at is not None:
            return RevokeResult.ALREADY_REVOKED

        now = int(time())
        if now >= expires_at:
            return RevokeResult.EXPIRED

        db.execute(
            """
            UPDATE temporary_permissions
            SET revoked_by = ?, revoked_at = ?
            WHERE id = ?
            """,
            (actor, max(now, granted_at), grant_id),
        )
        append_audit_event(
            db,
            actor,
            f"temporary-permission:{grant_id}",
            "allowed: Admin revoked temporary permission",
            "permission.revoked",
        )
        return RevokeResult.REVOKED
