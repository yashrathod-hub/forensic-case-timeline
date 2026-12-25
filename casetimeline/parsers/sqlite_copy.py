"""Open a copy of an SQLite database, so the evidence is never changed."""
import os
import shutil
import sqlite3
import tempfile
from contextlib import contextmanager


@contextmanager
def open_copy(path):
    with tempfile.TemporaryDirectory() as folder:
        copy = os.path.join(folder, "copy.db")
        shutil.copyfile(path, copy)
        # Recent records can still be in the -wal file next to the database.
        if os.path.exists(path + "-wal"):
            shutil.copyfile(path + "-wal", copy + "-wal")
        db = sqlite3.connect(copy)
        db.text_factory = lambda raw: raw.decode("utf-8", "replace")
        try:
            yield db
        finally:
            db.close()
