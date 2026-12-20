import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from flask import (
    Flask,
    abort,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)


PAGE_SIZE = 50

RESULT_LABELS = {
    "success": "Successful sign-in",
    "bad_password": "Incorrect password",
    "unknown_user": "Unknown username",
    "locked": "Account locked",
    "throttled": "Rate limited",
}

# Timestamp, outcome group, and row ID together identify a position
# even when multiple attempts share the same second.
CURSOR_PATTERN = re.compile(r"-?[0-9]{1,19}:[01]:[0-9]{1,19}")


def can_view_login_monitoring(db, username, session_version):
    if not isinstance(username, str) or type(session_version) is not int:
        return False

    return db.execute(
        """
        SELECT 1
        FROM users AS u
        JOIN role_permissions AS rp
          ON rp.role_name = u.role_name AND rp.permission = 'read'
        JOIN resource_acl AS acl
          ON acl.role_name = rp.role_name
         AND acl.permission = rp.permission
         AND acl.resource_name = 'user-management'
        WHERE u.username = ?
          AND u.role_name = 'Admin'
          AND u.locked_at IS NULL
          AND u.session_version = ?
        """,
        (username, session_version),
    ).fetchone() is not None


def register_login_monitoring(app: Flask, db_path: Path) -> None:
    @app.get("/admin/login-monitoring")
    def login_monitoring_page():
        actor = session.get("user_id")
        if actor is None:
            return redirect(url_for("home"), code=303)

        with closing(sqlite3.connect(db_path)) as db:
            db.row_factory = sqlite3.Row

            # Check authorization and read the page from the same snapshot.
            db.execute("BEGIN")
            if not can_view_login_monitoring(
                db, actor, session.get("session_version")
            ):
                abort(403)

            username = request.args.get("username", "").strip()
            locked_only = request.args.get("locked") == "1"
            outcome = request.args.get("outcome", "all")
            before = request.args.get("before")

            if len(username) > 128:
                abort(400, description="Username filter is too long.")
            if outcome not in {"all", "successful", "unsuccessful"}:
                abort(400, description="Invalid outcome filter.")

            clauses = []
            values = []

            if username:
                clauses.append("a.attempted_username = ?")
                values.append(username)
            if locked_only:
                clauses.append("u.locked_at IS NOT NULL")
            if outcome != "all":
                clauses.append("a.is_success = ?")
                values.append(int(outcome == "successful"))
            if before is not None:
                if CURSOR_PATTERN.fullmatch(before) is None:
                    abort(400, description="Invalid page cursor.")

                timestamp, is_success, attempt_id = map(int, before.split(":"))
                if not (
                    -(2**63) <= timestamp <= 2**63 - 1
                    and 1 <= attempt_id <= 2**63 - 1
                ):
                    abort(400, description="Invalid page cursor.")

                clauses.append("(a.attempted_at, a.is_success, a.id) < (?, ?, ?)")
                values.extend((timestamp, is_success, attempt_id))

            where = " WHERE " + " AND ".join(clauses) if clauses else ""
            rows = db.execute(
                """
                SELECT a.id, a.attempted_username, a.account_username,
                       a.attempted_at, a.result, a.is_success, u.locked_at
                FROM monitored_login_attempts AS a
                LEFT JOIN users AS u ON u.username = a.account_username
                """
                + where
                + " ORDER BY a.attempted_at DESC, a.is_success DESC, a.id DESC LIMIT ?",
                (*values, PAGE_SIZE + 1),
            ).fetchall()

        visible = rows[:PAGE_SIZE]
        next_before = None
        if len(rows) > PAGE_SIZE:
            last = visible[-1]
            next_before = f"{last['attempted_at']}:{last['is_success']}:{last['id']}"

        attempts = [
            {
                "username": row["attempted_username"],
                "timestamp": datetime.fromtimestamp(
                    row["attempted_at"], tz=timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S"),
                "result": RESULT_LABELS[row["result"]],
                "account_status": (
                    "No account matched"
                    if row["account_username"] is None
                    else "Locked" if row["locked_at"] is not None
                    else "Not locked"
                ),
            }
            for row in visible
        ]

        response = make_response(render_template(
            "login_monitoring.html",
            attempts=attempts,
            username=username,
            locked_only=locked_only,
            outcome=outcome,
            before=before,
            next_before=next_before,
        ))
        response.headers["Cache-Control"] = "no-store"
        return response
