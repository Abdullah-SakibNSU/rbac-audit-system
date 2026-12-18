import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

import audit_log

# Open the real database in read-only mode.
source_uri = Path(audit_log.DB_PATH).resolve().as_uri() + "?mode=ro"

with TemporaryDirectory() as temp_dir:
    copy_path = Path(temp_dir) / "audit_demo.sqlite3"

    with closing(sqlite3.connect(source_uri, uri=True)) as source:
        with closing(sqlite3.connect(copy_path)) as copy:
            source.backup(copy)
            with copy:
                copy.execute(
                    "UPDATE audit_events SET outcome = ? WHERE id = ?",
                    ("allowed", 1),
                )

    # Point the verifier at the temporary copy for this run only.
    audit_log.DB_PATH = copy_path
    audit_log.verify_log()
