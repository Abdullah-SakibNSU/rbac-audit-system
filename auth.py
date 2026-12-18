import sqlite3
from contextlib import closing
from getpass import getpass

from werkzeug.security import check_password_hash

from db import DB_PATH


def authenticate(username, password):
    with closing(sqlite3.connect(DB_PATH)) as db:
        user = db.execute(
            "SELECT username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if user is None:
        return None

    stored_username, stored_hash = user
    if check_password_hash(stored_hash, password):
        return stored_username

    return None


if __name__ == "__main__":
    username = input("Username: ").strip()
    password = getpass("Password: ")

    if authenticate(username, password) is not None:
        print("Login accepted.")
    else:
        print("Invalid username or password.")
