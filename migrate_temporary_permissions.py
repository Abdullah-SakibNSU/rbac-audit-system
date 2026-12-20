import sqlite3


def _create_table(db: sqlite3.Connection, table: str) -> None:
    # The table name is supplied only by the migration below.
    if table not in {"temporary_permissions", "temporary_permissions_new"}:
        raise ValueError("Unexpected migration table name.")

    db.execute(
        f"""
        CREATE TABLE {table} (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL REFERENCES users(username),
            resource_name TEXT NOT NULL REFERENCES resources(name),
            permission TEXT NOT NULL,
            granted_by TEXT NOT NULL REFERENCES users(username),
            granted_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_by TEXT REFERENCES users(username),
            revoked_at INTEGER,

            CHECK (
                (resource_name = 'delete-demo.txt' AND permission = 'delete')
                OR
                (resource_name = 'manager-notes.txt'
                 AND permission IN ('read', 'write'))
                OR
                (resource_name = 'handbook.txt' AND permission = 'read')
            ),
            CHECK (expires_at > granted_at),
            CHECK (
                (revoked_at IS NULL AND revoked_by IS NULL)
                OR
                (revoked_at IS NOT NULL AND revoked_by IS NOT NULL
                 AND revoked_at >= granted_at)
            )
        )
        """
    )


def migrate(db: sqlite3.Connection) -> None:
    """Install or upgrade temporary-grant storage."""
    if db.in_transaction:
        raise RuntimeError("Run this migration outside an active transaction.")

    db.execute("PRAGMA foreign_keys = ON")

    with db:
        db.execute("BEGIN IMMEDIATE")

        # Register the resource for the foreign key. This grants no role access.
        db.execute(
            """
            INSERT INTO resources (name)
            VALUES ('delete-demo.txt')
            ON CONFLICT(name) DO NOTHING
            """
        )

        existing = db.execute(
            """
            SELECT sql
            FROM sqlite_schema
            WHERE type = 'table' AND name = 'temporary_permissions'
            """
        ).fetchone()

        if existing is None:
            _create_table(db, "temporary_permissions")
        elif "'delete-demo.txt'" not in existing[0]:
            _create_table(db, "temporary_permissions_new")

            db.execute(
                """
                INSERT INTO temporary_permissions_new (
                    id, username, resource_name, permission, granted_by,
                    granted_at, expires_at, revoked_by, revoked_at
                )
                SELECT id, username, resource_name, permission, granted_by,
                       granted_at, expires_at, revoked_by, revoked_at
                FROM temporary_permissions
                """
            )

            db.execute("DROP TABLE temporary_permissions")
            db.execute(
                "ALTER TABLE temporary_permissions_new "
                "RENAME TO temporary_permissions"
            )

        db.execute(
            """
            CREATE INDEX IF NOT EXISTS temporary_permissions_lookup
            ON temporary_permissions (
                username, resource_name, permission, expires_at
            )
            WHERE revoked_at IS NULL
            """
        )

        db.execute(
            """
            CREATE TRIGGER IF NOT EXISTS temporary_permissions_no_new_handbook
            BEFORE INSERT ON temporary_permissions
            WHEN NEW.resource_name = 'handbook.txt'
            BEGIN
                SELECT RAISE(ABORT, 'New temporary handbook grants are not allowed');
            END
            """
        )

        db.execute(
            """
            CREATE TRIGGER IF NOT EXISTS temporary_permissions_no_update_to_handbook
            BEFORE UPDATE OF resource_name ON temporary_permissions
            WHEN NEW.resource_name = 'handbook.txt'
                 AND OLD.resource_name <> 'handbook.txt'
            BEGIN
                SELECT RAISE(ABORT, 'New temporary handbook grants are not allowed');
            END
            """
        )

        if db.execute(
            "PRAGMA foreign_key_check(temporary_permissions)"
        ).fetchone() is not None:
            raise RuntimeError("Temporary permissions failed the foreign-key check.")
