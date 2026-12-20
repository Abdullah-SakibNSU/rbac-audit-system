import sqlite3
from contextlib import closing
from time import time

from flask import abort, flash, redirect, render_template, request, session, url_for

from authorization import USER_MANAGEMENT, can_access_resource
from temporary_permissions import (
    ALLOWED_GRANTS,
    MAX_DURATION_MINUTES,
    GrantResult,
    RevokeResult,
    grant_temporary_permission,
    revoke_temporary_permission,
)


GRANT_MESSAGES = {
    GrantResult.GRANTED: "Temporary permission granted.",
    GrantResult.INVALID: "Choose a user, a supported operation, and a valid duration.",
    GrantResult.NOT_FOUND: "That user no longer exists.",
    GrantResult.ALREADY_ACTIVE: "That user already has an active grant for this operation.",
}

REVOKE_MESSAGES = {
    RevokeResult.REVOKED: "Temporary permission revoked.",
    RevokeResult.INVALID: "Invalid grant ID.",
    RevokeResult.NOT_FOUND: "That grant no longer exists.",
    RevokeResult.ALREADY_REVOKED: "That grant was already revoked.",
    RevokeResult.EXPIRED: "That grant has already expired.",
}


def _parse_positive_int(value, max_digits):
    if (
        not value
        or len(value) > max_digits
        or not value.isascii()
        or not value.isdecimal()
    ):
        return 0
    return int(value)


def register_temporary_permissions(
    app, db_path, *, signed_in_username, ensure_form_token, check_form_token
):
    @app.route("/admin/temporary-permissions", methods=["GET", "POST"])
    def temporary_permissions_page():
        actor = signed_in_username()
        if actor is None:
            return redirect(url_for("home"), code=303)

        version = session.get("session_version")

        if request.method == "POST":
            check_form_token()
            action = request.form.get("action")

            try:
                if action == "grant":
                    resource, _, permission = request.form.get("operation", "").partition(":")
                    result, _ = grant_temporary_permission(
                        db_path,
                        actor,
                        version,
                        request.form.get("username", "").strip(),
                        resource,
                        permission,
                        _parse_positive_int(request.form.get("duration_minutes"), 4),
                    )
                    if result is GrantResult.FORBIDDEN:
                        abort(403)
                    message = GRANT_MESSAGES[result]

                elif action == "revoke":
                    result = revoke_temporary_permission(
                        db_path,
                        actor,
                        version,
                        _parse_positive_int(request.form.get("grant_id"), 19),
                    )
                    if result is RevokeResult.FORBIDDEN:
                        abort(403)
                    message = REVOKE_MESSAGES[result]

                else:
                    abort(400, description="Unknown temporary permission action.")

            except sqlite3.Error:
                app.logger.exception("Temporary permission change failed")
                abort(500, description="Could not save the temporary permission change.")

            flash(message)
            return redirect(url_for("temporary_permissions_page"), code=303)

        with closing(sqlite3.connect(db_path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")

            if not can_access_resource(db, actor, version, USER_MANAGEMENT, "read"):
                abort(403)

            may_change = can_access_resource(
                db, actor, version, USER_MANAGEMENT, "write"
            )
            users = (
                db.execute("SELECT username FROM users ORDER BY username").fetchall()
                if may_change
                else []
            )

            now = int(time())
            grants = db.execute(
                """
                SELECT id, username, resource_name, permission, granted_by,
                       datetime(expires_at, 'unixepoch') AS expires_utc
                FROM temporary_permissions
                WHERE revoked_at IS NULL
                  AND granted_at <= ?
                  AND expires_at > ?
                ORDER BY expires_at, id
                """,
                (now, now),
            ).fetchall()

        ensure_form_token()
        response = app.make_response(
            render_template(
                "temporary_permissions.html",
                grants=grants,
                users=users,
                may_change=may_change,
                operations=sorted(ALLOWED_GRANTS),
                max_duration=MAX_DURATION_MINUTES,
            )
        )
        response.headers["Cache-Control"] = "no-store"
        return response
