import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile

from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.exceptions import Forbidden
from werkzeug.security import generate_password_hash

from audit_log import log_delete, log_read, log_write, verify_log
from auth import authenticate
from db import DB_PATH
from permissions import can_access_resource


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["RBAC_SECRET_KEY"]

PROTECTED_DIR = Path(__file__).resolve().parent / "protected_files"
MANAGER_NOTES = "manager-notes.txt"
DELETE_DEMO_FILE = "delete-demo.txt"
MAX_NOTES_LENGTH = 10_000

USER_MANAGEMENT = "user-management"
CREATABLE_ROLES = ("Manager", "Employee")
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_]{3,32}")

READABLE_FILES = {
    "handbook.txt": PROTECTED_DIR / "handbook.txt",
    MANAGER_NOTES: PROTECTED_DIR / MANAGER_NOTES,
}


def ensure_form_token():
    if "form_token" not in session:
        session["form_token"] = token_urlsafe(32)


def check_form_token():
    expected = session.get("form_token")
    if not expected or request.form.get("form_token") != expected:
        abort(403)


def can_manage_users(signed_in_username, permission):
    if signed_in_username is None:
        return False

    with closing(sqlite3.connect(DB_PATH)) as db:
        row = db.execute(
            "SELECT role_name FROM users WHERE username = ?",
            (signed_in_username,),
        ).fetchone()

    # Keep this page Admin-only even if another role gets an ACL grant later.
    return (
        row is not None
        and row[0] == "Admin"
        and can_access_resource(signed_in_username, USER_MANAGEMENT, permission)
    )


@app.context_processor
def rolepilot_navigation():
    """Supply the signed-in username and sidebar links to the shared layout."""
    signed_in_username = session.get("username")
    navigation = {
        "current_username": None,
        "show_audit_link": False,
        "show_manage_users_link": False,
    }

    if signed_in_username is None:
        return navigation

    with closing(sqlite3.connect(DB_PATH)) as db:
        row = db.execute(
            "SELECT username FROM users WHERE username = ?",
            (signed_in_username,),
        ).fetchone()

    if row is not None:
        navigation["current_username"] = row[0]
        navigation["show_audit_link"] = can_access_resource(
            signed_in_username, "audit-log", "read"
        )
        navigation["show_manage_users_link"] = can_manage_users(signed_in_username, "read")

    return navigation


@app.get("/")
def home():
    ensure_form_token()
    return render_template("home.html", max_notes_length=MAX_NOTES_LENGTH)


@app.post("/login")
def login():
    check_form_token()

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    signed_in_username = authenticate(username, password)

    if signed_in_username is None:
        return render_template(
            "home.html",
            error="Invalid username or password.",
            max_notes_length=MAX_NOTES_LENGTH,
        ), 401

    session.clear()
    session["username"] = signed_in_username
    return redirect(url_for("home"))


@app.post("/logout")
def logout():
    check_form_token()
    session.clear()
    return redirect(url_for("home"))


@app.get("/files/<resource_name>")
def read_file(resource_name):
    signed_in_username = session.get("username")

    if signed_in_username is None:
        log_read(None, resource_name, "denied: not signed in")
        return redirect(url_for("home"))

    path = READABLE_FILES.get(resource_name)
    if path is None:
        log_read(signed_in_username, resource_name, "not found")
        abort(404)

    if not can_access_resource(signed_in_username, resource_name, "read"):
        log_read(signed_in_username, resource_name, "denied: forbidden")
        abort(403)

    try:
        content = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        log_read(signed_in_username, resource_name, "not found")
        abort(404)

    log_read(signed_in_username, resource_name, "allowed")
    return Response(
        content,
        mimetype="text/plain",
        headers={"Cache-Control": "no-store"},
    )


@app.post("/files/manager-notes.txt/edit")
def save_manager_notes():
    signed_in_username = session.get("username")

    if signed_in_username is None:
        log_write(None, MANAGER_NOTES, "denied: not signed in")
        return redirect(url_for("home"), code=303)

    try:
        check_form_token()
    except Forbidden:
        log_write(signed_in_username, MANAGER_NOTES, "denied: invalid form token")
        raise

    if not can_access_resource(signed_in_username, MANAGER_NOTES, "write"):
        log_write(signed_in_username, MANAGER_NOTES, "denied: forbidden")
        abort(403)

    content = request.form.get("content")
    if content is None or not content.strip() or len(content) > MAX_NOTES_LENGTH:
        log_write(signed_in_username, MANAGER_NOTES, "rejected: invalid content")
        abort(400, description="Enter between 1 and 10,000 characters of notes.")

    path = READABLE_FILES[MANAGER_NOTES]
    temp_path = None

    try:
        # Close the temporary file before replacing the destination on Windows.
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as temp:
            temp_path = Path(temp.name)
            temp.write(content)

        os.replace(temp_path, path)
        temp_path = None
    except OSError:
        app.logger.exception("Could not save manager notes")
        log_write(signed_in_username, MANAGER_NOTES, "error: save failed")
        abort(500, description="Could not save the notes.")
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                app.logger.warning(
                    "Could not remove temporary notes file", exc_info=True
                )

    log_write(signed_in_username, MANAGER_NOTES, "allowed")
    return redirect(url_for("read_file", resource_name=MANAGER_NOTES), code=303)


@app.post("/files/delete-demo.txt/delete")
def delete_demo_file():
    signed_in_username = session.get("username")

    if signed_in_username is None:
        log_delete(None, DELETE_DEMO_FILE, "denied: not signed in")
        return redirect(url_for("home"), code=303)

    try:
        check_form_token()
    except Forbidden:
        log_delete(signed_in_username, DELETE_DEMO_FILE, "denied: invalid form token")
        raise

    if not can_access_resource(signed_in_username, DELETE_DEMO_FILE, "delete"):
        log_delete(signed_in_username, DELETE_DEMO_FILE, "denied: forbidden")
        abort(403)

    path = PROTECTED_DIR / DELETE_DEMO_FILE

    try:
        path.unlink()
    except FileNotFoundError:
        log_delete(signed_in_username, DELETE_DEMO_FILE, "not found")
        abort(404, description="The demo file does not exist.")
    except OSError:
        app.logger.exception("Could not delete the demo file")
        log_delete(signed_in_username, DELETE_DEMO_FILE, "error: delete failed")
        abort(500, description="Could not delete the demo file.")

    log_delete(signed_in_username, DELETE_DEMO_FILE, "allowed")
    return redirect(url_for("home"), code=303)


@app.route("/admin/audit", methods=["GET", "POST"])
def audit_page():
    signed_in_username = session.get("username")

    if signed_in_username is None:
        return redirect(url_for("home"), code=303)

    if not can_access_resource(signed_in_username, "audit-log", "read"):
        abort(403)

    lines = []
    verified = None

    if request.method == "POST":
        check_form_token()
        verified = verify_log(emit=lines.append)
    else:
        ensure_form_token()

    response = app.make_response(
        render_template("audit.html", lines=lines, verified=verified)
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def render_users_page(may_create, *, error=None, status=200):
    with closing(sqlite3.connect(DB_PATH)) as db:
        users = db.execute(
            "SELECT username, role_name FROM users ORDER BY username"
        ).fetchall()

    response = app.make_response((
        render_template(
            "users.html",
            users=users,
            may_create=may_create,
            creatable_roles=CREATABLE_ROLES,
            error=error,
        ),
        status,
    ))
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/admin/users", methods=["GET", "POST"])
def manage_users():
    actor_username = session.get("username")
    is_submission = request.method == "POST"
    log_attempt = log_write if is_submission else log_read

    if actor_username is None:
        log_attempt(None, USER_MANAGEMENT, "denied: not signed in")
        return redirect(url_for("home"), code=303)

    if not can_manage_users(actor_username, "read"):
        log_attempt(actor_username, USER_MANAGEMENT, "denied: forbidden")
        abort(403)

    may_create = can_manage_users(actor_username, "write")

    if not is_submission:
        ensure_form_token()
        response = render_users_page(may_create)
        log_read(actor_username, USER_MANAGEMENT, "allowed: listed users")
        return response

    if not may_create:
        log_write(actor_username, USER_MANAGEMENT, "denied: forbidden")
        abort(403)

    try:
        check_form_token()
    except Forbidden:
        log_write(actor_username, USER_MANAGEMENT, "denied: invalid form token")
        raise

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role_name = request.form.get("role_name", "")

    if not USERNAME_PATTERN.fullmatch(username):
        error = "Use 3–32 letters, digits, or underscores for the username."
    elif not 12 <= len(password) <= 128 or not password.strip():
        error = "Enter a non-blank password of 12–128 characters."
    elif role_name not in CREATABLE_ROLES:
        error = "Choose Manager or Employee."
    else:
        error = None

    if error:
        log_write(actor_username, USER_MANAGEMENT, "rejected: invalid account details")
        return render_users_page(may_create, error=error, status=400)

    password_hash = generate_password_hash(password)

    try:
        with closing(sqlite3.connect(DB_PATH)) as db, db:
            db.execute("PRAGMA foreign_keys = ON")
            result = db.execute(
                """
                INSERT INTO users (username, password_hash, role_name)
                VALUES (?, ?, ?)
                ON CONFLICT(username) DO NOTHING
                """,
                (username, password_hash, role_name),
            )
            created = result.rowcount == 1
    except sqlite3.Error:
        app.logger.exception("Could not create user")
        try:
            log_write(actor_username, USER_MANAGEMENT, "error: account creation failed")
        except sqlite3.Error:
            app.logger.exception("Could not audit the account creation failure")
        abort(500, description="Could not create the account.")

    if not created:
        log_write(actor_username, USER_MANAGEMENT, "rejected: duplicate username")
        return render_users_page(
            may_create, error="That username already exists.", status=409
        )

    try:
        log_write(
            actor_username,
            USER_MANAGEMENT,
            f"allowed: created {username} with role {role_name}",
        )
    except sqlite3.Error:
        app.logger.exception("Account created, but the audit write failed")
        flash(f"Created {username}, but the audit entry could not be saved.")
    else:
        flash(f"Created {username} with role {role_name}.")

    return redirect(url_for("manage_users"), code=303)
