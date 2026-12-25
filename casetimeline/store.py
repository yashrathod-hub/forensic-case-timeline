"""The case database: evidence, events and findings in one SQLite file."""
import hashlib
import os
import sqlite3
import struct
from datetime import datetime, timezone

from .event import Context
from .parsers import find_parser

SCHEMA = """
CREATE TABLE evidence (
    id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, size INTEGER NOT NULL,
    sha256 TEXT NOT NULL, parser TEXT, note TEXT NOT NULL);
CREATE TABLE events (
    id INTEGER PRIMARY KEY, time TEXT NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL,
    actor TEXT NOT NULL, detail TEXT NOT NULL, record TEXT NOT NULL,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id));
CREATE TABLE findings (
    id INTEGER PRIMARY KEY, severity TEXT NOT NULL, title TEXT NOT NULL,
    technique TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE finding_events (
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    event_id INTEGER NOT NULL REFERENCES events(id));
CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE INDEX events_time ON events(time);
CREATE INDEX events_kind ON events(kind, actor, time);
"""


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while block := handle.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def open_case(path):
    if not os.path.isfile(path):
        raise ValueError(f"case not found: {path}")
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def list_files(folder):
    """Every ordinary file under the folder. Links are not followed."""
    for root, folders, files in os.walk(folder):
        folders.sort()
        for name in sorted(files):
            path = os.path.join(root, name)
            if os.path.isfile(path) and not os.path.islink(path):
                yield path


def read_events(path, parser, context):
    """Return the events that could be read, noting any problem on the way."""
    events = []
    try:
        for event in parser(path, context):
            events.append(event)
    except (sqlite3.Error, ValueError, TypeError, OverflowError, LookupError, struct.error) as error:
        context.notes.append(f"stopped early: {error}")
    return events


def create_case(case_path, folder, year, zone, zone_name):
    """Hash and read every file in the evidence folder."""
    folder, case_path = os.path.realpath(folder), os.path.realpath(case_path)
    if not os.path.isdir(folder):
        raise ValueError(f"evidence folder not found: {folder}")
    if os.path.exists(case_path):
        raise ValueError(f"{case_path} already exists")
    if case_path.startswith(os.path.join(folder, "")):
        raise ValueError("save the case outside the evidence folder, so the evidence is not changed")

    db = sqlite3.connect(case_path)
    try:
        fill_case(db, folder, year, zone, zone_name)
    except BaseException:                                  # do not leave half a case behind
        db.close()
        os.remove(case_path)
        raise
    return db


def fill_case(db, folder, year, zone, zone_name):
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db:
        db.executemany("INSERT INTO settings VALUES (?, ?)", [
            ("evidence folder", folder), ("created", created),
            ("time zone for local times", zone_name), ("year for logs without one", str(year))])
        for path in list_files(folder):
            parser = find_parser(os.path.basename(path))
            context = Context(year, zone)
            digest = hash_file(path)                       # hash first, then read
            events = read_events(path, parser, context) if parser else []
            evidence_id = db.execute(
                "INSERT INTO evidence (path, size, sha256, parser, note) VALUES (?, ?, ?, ?, ?)",
                (os.path.relpath(path, folder).replace(os.sep, "/"), os.path.getsize(path), digest,
                 f"{parser.__module__.rsplit('.', 1)[-1]}.{parser.__name__}" if parser else None,
                 "; ".join(context.notes))).lastrowid
            db.executemany(
                "INSERT INTO events (time, kind, action, actor, detail, record, evidence_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(event.time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), event.kind,
                  event.action, event.actor, event.detail, event.record, evidence_id)
                 for event in events])


def verify(db, folder=None):
    """Hash the evidence again. Return a list of differences."""
    if folder is None:
        folder = db.execute("SELECT value FROM settings WHERE name = 'evidence folder'").fetchone()[0]
    problems, known = [], set()
    for row in db.execute("SELECT path, sha256 FROM evidence"):
        known.add(row["path"])
        path = os.path.join(folder, row["path"])
        if not os.path.isfile(path):
            problems.append(f"missing: {row['path']}")
        elif hash_file(path) != row["sha256"]:
            problems.append(f"changed: {row['path']}")
    for path in list_files(folder):
        name = os.path.relpath(path, folder).replace(os.sep, "/")
        if name not in known:
            problems.append(f"new: {name}")
    return problems
