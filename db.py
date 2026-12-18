import sqlite3
from contextlib import closing
from pathlib import Path

from getpass import getpass

from werkzeug.security import generate_password_hash


DB_PATH = Path(__file__).with_name("rbac.db")

STARTING_PERMISSIONS = {
    "Admin": ("read", "write", "delete"),
    "Manager": ("read", "write"),
    "Employee": ("read",),
}


def initialize_database():
    with closing(sqlite3.connect(DB_PATH)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")

        db.execute("""
            CREATE TABLE IF NOT EXISTS roles (
                name TEXT NOT NULL PRIMARY KEY
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS role_permissions (
                role_name TEXT NOT NULL REFERENCES roles(name),
                permission TEXT NOT NULL CHECK (
                    permission IN ('read', 'write', 'delete')
                ),
                PRIMARY KEY (role_name, permission)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role_name TEXT NOT NULL REFERENCES roles(name)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS resources (
                name TEXT NOT NULL PRIMARY KEY
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS resource_acl (
                resource_name TEXT NOT NULL REFERENCES resources(name),
                role_name TEXT NOT NULL REFERENCES roles(name),
                permission TEXT NOT NULL CHECK (
                    permission IN ('read', 'write', 'delete')
                ),
                PRIMARY KEY (resource_name, role_name, permission)
            )
        """)

        demo_acl = {
            "handbook.txt": {
                "Admin": ("read", "write", "delete"),
                "Manager": ("read", "write"),
                # The file permits Employee write, but the role does not yet.
                "Employee": ("read", "write"),
            },
            "manager-notes.txt": {
                "Admin": ("read", "write", "delete"),
                "Manager": ("read", "write"),
            },
        }

        for resource, grants in demo_acl.items():
            result = db.execute(
                "INSERT INTO resources (name) VALUES (?) ON CONFLICT(name) DO NOTHING",
                (resource,),
            )
            if result.rowcount == 1:
                db.executemany(
                    """
                    INSERT INTO resource_acl (resource_name, role_name, permission)
                    VALUES (?, ?, ?)
                    """,
                    [
                        (resource, role, permission)
                        for role, permissions in grants.items()
                        for permission in permissions
                    ],
                )



        for role, permissions in STARTING_PERMISSIONS.items():
            result = db.execute(
                "INSERT INTO roles (name) VALUES (?) ON CONFLICT(name) DO NOTHING",
                (role,),
            )
            # Give a role its starting permissions only when it's first created.
            if result.rowcount == 1:
                db.executemany(
                    "INSERT INTO role_permissions (role_name, permission) VALUES (?, ?)",
                    [(role, permission) for permission in permissions],
                )

        for role, permission in db.execute(
            "SELECT role_name, permission FROM role_permissions ORDER BY role_name, permission"
        ):
            print(f"{role}: {permission}")


def create_demo_users():
    demo_users = [
        ("admin", "Admin"),
        ("manager", "Manager"),
        ("employee", "Employee"),
    ]

    with closing(sqlite3.connect(DB_PATH)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")

        for username, role in demo_users:
            existing_user = db.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()

            if existing_user is not None:
                print(f"{username} already exists; skipping.")
                continue

            while True:
                password = getpass(f"Choose a demo password for {username}: ")
                if len(password) >= 12:
                    break
                print("Use at least 12 characters.")

            db.execute(
                "INSERT INTO users (username, password_hash, role_name) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role),
            )
            print(f"Created {username} -> {role}")


def create_demo_users():
    demo_users = [
        ("admin", "Admin"),
        ("manager", "Manager"),
        ("employee", "Employee"),
    ]

    with closing(sqlite3.connect(DB_PATH)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")

        for username, role in demo_users:
            existing_user = db.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()

            if existing_user is not None:
                print(f"{username} already exists; skipping.")
                continue

            while True:
                password = getpass(f"Choose a demo password for {username}: ")
                if len(password) >= 12:
                    break
                print("Use at least 12 characters.")

            db.execute(
                "INSERT INTO users (username, password_hash, role_name) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role),
            )
            print(f"Created {username} -> {role}")


def create_demo_users():
    demo_users = [
        ("admin", "Admin"),
        ("manager", "Manager"),
        ("employee", "Employee"),
    ]

    with closing(sqlite3.connect(DB_PATH)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")

        for username, role in demo_users:
            existing_user = db.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()

            if existing_user is not None:
                print(f"{username} already exists; skipping.")
                continue

            while True:
                password = getpass(f"Choose a demo password for {username}: ")
                if len(password) >= 12:
                    break
                print("Use at least 12 characters.")

            db.execute(
                "INSERT INTO users (username, password_hash, role_name) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role),
            )
            print(f"Created {username} -> {role}")


if __name__ == "__main__":
    initialize_database()
    create_demo_users()