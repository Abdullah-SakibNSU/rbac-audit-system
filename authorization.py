import sqlite3
from time import time


FILE_PERMISSIONS = frozenset({"read", "write", "delete"})
USER_MANAGEMENT = "user-management"
TEMPORARY_FILE_PERMISSIONS = frozenset({
    ("delete-demo.txt", "delete"),
    ("manager-notes.txt", "read"),
    ("manager-notes.txt", "write"),
})




def _has_grants(
    db: sqlite3.Connection,
    username: str | None,
    session_version: int | None,
    resource: str,
    permissions: tuple[str, ...],
    *,
    admin_only: bool = False,
) -> bool:
    if not isinstance(username, str) or not username:
        return False
    if type(session_version) is not int or not 0 <= session_version <= 2**63 - 1:
        return False
    if not isinstance(resource, str) or not resource:
        return False

    required = frozenset(permissions)
    if not required or not required <= FILE_PERMISSIONS:
        return False

    placeholders = ", ".join("?" for _ in required)
    row = db.execute(
        f"""
        SELECT 1
        FROM users AS u
        JOIN role_permissions AS rp ON rp.role_name = u.role_name
        JOIN resource_acl AS acl
          ON acl.role_name = u.role_name
         AND acl.permission = rp.permission
        JOIN resources AS r ON r.name = acl.resource_name
        WHERE u.username = ?
          AND u.locked_at IS NULL
          AND u.session_version = ?
          AND r.name = ?
          AND (? = 0 OR u.role_name = 'Admin')
          AND rp.permission IN ({placeholders})
        GROUP BY u.username
        HAVING COUNT(DISTINCT rp.permission) = ?
        """,
        (
            username, session_version, resource, int(admin_only),
            *sorted(required), len(required),
        ),
    ).fetchone()
    return row is not None


def _has_temporary_grant(
    db: sqlite3.Connection,
    username: str,
    session_version: int,
    resource: str,
    permission: str,
) -> bool:
    now = int(time())
    row = db.execute(
        """
        SELECT 1
        FROM temporary_permissions AS tp
        JOIN users AS u ON u.username = tp.username
        JOIN resources AS r ON r.name = tp.resource_name
        WHERE u.username = ?
          AND u.locked_at IS NULL
          AND u.session_version = ?
          AND r.name = ?
          AND tp.permission = ?
          AND tp.revoked_at IS NULL
          AND tp.granted_at <= ?
          AND tp.expires_at > ?
        LIMIT 1
        """,
        (username, session_version, resource, permission, now, now),
    ).fetchone()
    return row is not None


def can_access_resource(
    db: sqlite3.Connection,
    username: str | None,
    session_version: int | None,
    resource: str,
    permission: str,
    *,
    allow_temporary: bool = False,
) -> bool:
    if not isinstance(username, str) or not username:
        return False
    if type(session_version) is not int or not 0 <= session_version <= 2**63 - 1:
        return False
    if not isinstance(resource, str) or not isinstance(permission, str):
        return False

    if _has_grants(
        db,
        username,
        session_version,
        resource,
        (permission,),
        admin_only=(resource == USER_MANAGEMENT),
    ):
        return True

    if not allow_temporary or (resource, permission) not in TEMPORARY_FILE_PERMISSIONS:
        return False

    return _has_temporary_grant(db, username, session_version, resource, permission)


def can_view_login_monitoring(
    db: sqlite3.Connection,
    username: str | None,
    session_version: int | None,
) -> bool:
    return can_access_resource(
        db, username, session_version, USER_MANAGEMENT, "read"
    )


def can_unlock_account(
    db: sqlite3.Connection,
    username: str | None,
    session_version: int | None,
) -> bool:
    return _has_grants(
        db,
        username,
        session_version,
        USER_MANAGEMENT,
        ("read", "write"),
        admin_only=True,
    )
