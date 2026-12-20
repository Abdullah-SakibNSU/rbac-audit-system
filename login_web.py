import sqlite3
from collections import deque
from contextlib import closing
from hmac import compare_digest
from pathlib import Path
from secrets import token_urlsafe
from threading import Lock
from time import monotonic

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from account_unlock import UnlockResult, unlock_account
from login_monitoring import LoginDenial, authenticate_with_outcome


LOGIN_ERRORS = {
    LoginDenial.INVALID_CREDENTIALS: ("Invalid username or password.", 401),
    LoginDenial.ACCOUNT_LOCKED: (
        "Your account is locked. Contact an administrator to unlock it.",
        401,
    ),
    LoginDenial.THROTTLED: (
        "Too many sign-in requests. Wait a minute and try again.",
        429,
    ),
}


class LoginRateLimiter:
    """Single-process sliding-window limiter for the RolePilot demo."""

    def __init__(
        self,
        *,
        limit: int = 10,
        window_seconds: int = 60,
        max_clients: int = 1024,
    ):
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self.clients: dict[str, deque[float]] = {}
        self.overflow: deque[float] = deque()
        self.lock = Lock()

    def is_throttled(self, client: str) -> bool:
        with self.lock:
            now = monotonic()
            cutoff = now - self.window_seconds

            if client not in self.clients:
                if len(self.clients) >= self.max_clients:
                    for address, attempts in list(self.clients.items()):
                        if attempts[-1] <= cutoff:
                            del self.clients[address]

                if len(self.clients) < self.max_clients:
                    self.clients[client] = deque()

            attempts = self.clients.get(client, self.overflow)
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            if len(attempts) >= self.limit:
                return True

            attempts.append(now)
            return False


class LoginWeb:
    def __init__(self, db_path: Path, *, max_notes_length: int):
        self.db_path = db_path
        self.max_notes_length = max_notes_length
        self.limiter = LoginRateLimiter()

    def register(self, app: Flask) -> None:
        app.before_request(self.reject_invalid_session)
        app.add_url_rule(
            "/admin/users/unlock",
            endpoint="unlock_user",
            view_func=self.unlock_user,
            methods=["POST"],
        )

    @staticmethod
    def check_form_token() -> None:
        expected = session.get("form_token")
        submitted = request.form.get("form_token", "")
        if (
            not isinstance(expected, str)
            or not expected
            or not compare_digest(expected.encode("utf-8"), submitted.encode("utf-8"))
        ):
            abort(403)

    def reject_invalid_session(self) -> None:
        # RolePilot's existing user_id session key stores the username.
        if "user_id" not in session:
            return

        username = session.get("user_id")
        version = session.get("session_version")
        if not isinstance(username, str) or type(version) is not int:
            session.clear()
            return

        with closing(sqlite3.connect(self.db_path)) as db:
            account = db.execute(
                "SELECT locked_at, session_version FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if account is None or account[0] is not None or account[1] != version:
            session.clear()

    def login(self):
        self.check_form_token()

        # Use the connection address, not a client-supplied forwarding header.
        client = request.remote_addr or "unknown"
        outcome = authenticate_with_outcome(
            self.db_path,
            request.form.get("username", ""),
            request.form.get("password", ""),
            throttled=self.limiter.is_throttled(client),
        )

        if isinstance(outcome, LoginDenial):
            message, status_code = LOGIN_ERRORS[outcome]
            return (
                render_template(
                    "home.html",
                    error=message,
                    max_notes_length=self.max_notes_length,
                ),
                status_code,
                {"Cache-Control": "no-store"},
            )

        session.clear()
        session["user_id"] = outcome.username
        session["session_version"] = outcome.session_version
        session["form_token"] = token_urlsafe(32)
        return redirect(url_for("home"), code=303)

    def unlock_user(self):
        actor = session.get("user_id")
        if actor is None:
            return redirect(url_for("home"), code=303)

        self.check_form_token()
        target = request.form.get("username", "").strip()
        if not target or len(target) > 128:
            abort(400)

        result = unlock_account(
            self.db_path,
            actor,
            session.get("session_version"),
            target,
        )

        if result is UnlockResult.FORBIDDEN:
            abort(403)
        if result is UnlockResult.NOT_FOUND:
            abort(404)
        if result is UnlockResult.ALREADY_UNLOCKED:
            flash(f"{target} is already unlocked.")
        else:
            flash(f"Unlocked {target}. They can sign in again.")

            destination = (
            "locked_users"
            if request.form.get("return_to") == "locked_users"
            else "manage_users"
        )
        return redirect(url_for(destination), code=303)


       
