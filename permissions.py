import sqlite3
from contextlib import closing

from db import DB_PATH


FILE_PERMISSIONS = {"read", "write", "delete"}


def has_file_permission(username, permission):
    if not isinstance(username, str) or not username:
        return False
    if permission not in FILE_PERMISSIONS:
        return False

    with closing(sqlite3.connect(DB_PATH)) as db:
        grant = db.execute(
            """
            SELECT 1
            FROM users AS u
            JOIN role_permissions AS rp ON rp.role_name = u.role_name
            WHERE u.username = ? AND rp.permission = ?
            """,
            (username, permission),
        ).fetchone()

    return grant is not None


def can_access_resource(username, resource_name, permission):
    if not isinstance(username, str) or not username:
        return False
    if permission not in FILE_PERMISSIONS:
        return False

    with closing(sqlite3.connect(DB_PATH)) as db:
        grant = db.execute(
            """
            SELECT 1
            FROM users AS u
            JOIN role_permissions AS rp ON rp.role_name = u.role_name
            JOIN resource_acl AS acl
                ON acl.role_name = u.role_name
                AND acl.permission = rp.permission
            JOIN resources AS r ON r.name = acl.resource_name
            WHERE u.username = ? AND r.name = ? AND rp.permission = ?
            AND (r.name <> 'user-management' OR u.role_name = 'Admin')

            """,
            
            (username, resource_name, permission),
        ).fetchone()

    return grant is not None
