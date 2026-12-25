"""Rules that search the case database for activity worth a closer look.

Each rule yields (severity, title, ATT&CK technique, explanation, event ids).
A finding is a lead to check. It is not proof.
"""
import re
from collections import defaultdict
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

GUESSES, GUESS_WINDOW = 5, timedelta(minutes=10)
MISSING_PAGES, SCAN_WINDOW = 20, timedelta(minutes=5)

SQL_INJECTION = re.compile(
    r"""(?ix)
    \bunion\b[\s/*(]+((all|distinct)\b[\s/*(]+)?select\b     # union all select
    | ['"]\s*(or|and)\s+['"\d(]                # ' or '1'='1
    | ['"]\s*;\s*(drop|insert|update|delete)\b
    | \b(sleep|benchmark|pg_sleep)\s*\(
    | \binformation_schema\b
    """)
PROGRAM = re.compile(r"(?i)\.(exe|msi|scr|bat|cmd|ps1|vbs|js|hta|jar|apk|sh)(?= from |$)")


def time_of(row):
    return datetime.strptime(row["time"], "%Y-%m-%dT%H:%M:%SZ")


def password_guessing(db):
    failures = defaultdict(list)
    for row in db.execute("SELECT * FROM events WHERE kind = 'login' ORDER BY time, id"):
        failures[row["actor"]].append(row)
    for address, rows in failures.items():
        recent, flagged, failed, accepted = [], False, [], []
        for row in rows:
            if row["action"] == "failed":
                failed.append(row["id"])
                recent = [t for t in recent if time_of(row) - t <= GUESS_WINDOW] + [time_of(row)]
                flagged = flagged or len(recent) >= GUESSES
            elif flagged:
                accepted.append(row)
        if flagged:
            yield ("medium", f"Password guessing from {address}", "T1110",
                   f"{len(failed)} failed logins, with at least {GUESSES} inside "
                   f"{GUESS_WINDOW.seconds // 60} minutes.", failed)
        if accepted:
            yield ("high", f"Login from {address} after password guessing", "T1078",
                   f"First accepted at {accepted[0]['time']}, {accepted[0]['detail']}. "
                   "A guessed password may have worked.", [row["id"] for row in accepted])


def sql_injection(db):
    matches = defaultdict(list)
    for row in db.execute("SELECT * FROM events WHERE kind = 'web' ORDER BY time, id"):
        # Decode twice, because attackers sometimes encode a request twice.
        if SQL_INJECTION.search(unquote_plus(unquote_plus(row["detail"]))):
            matches[row["actor"]].append(row)
    for address, rows in matches.items():
        worked = sum(row["action"].startswith("2") for row in rows)
        yield ("high", f"SQL injection attempts from {address}", "T1190",
               f"Requests that look like SQL injection: {len(rows)}. Answered with a success code: {worked}. "
               "Check what those pages returned.", [row["id"] for row in rows])


def directory_scan(db):
    recent, flagged, count = defaultdict(list), {}, defaultdict(int)
    for row in db.execute(
            "SELECT * FROM events WHERE kind = 'web' AND action = '404' ORDER BY time, id"):
        address = row["actor"]
        count[address] += 1
        recent[address] = [old for old in recent[address]
                           if time_of(row) - time_of(old) <= SCAN_WINDOW] + [row]
        if len({old["detail"] for old in recent[address]}) >= MISSING_PAGES:
            flagged.setdefault(address, set()).update(old["id"] for old in recent[address])
    for address, ids in flagged.items():
        yield ("medium", f"Search for hidden pages from {address}", "T1595.003",
               f"{count[address]} requests for pages that do not exist, with at least "
               f"{MISSING_PAGES} different ones inside {SCAN_WINDOW.seconds // 60} minutes.",
               sorted(ids))


def program_downloads(db):
    rows = [row for row in db.execute("SELECT * FROM events WHERE kind = 'download' ORDER BY time, id")
            if PROGRAM.search(row["detail"])]
    if rows:
        yield ("low", "Program or script downloaded in a browser", "",
               f"Files that can run code: {len(rows)}. Check each one and where it came from.",
               [row["id"] for row in rows])


def deleted_files(db):
    rows = db.execute("SELECT id, record, evidence_id FROM events WHERE kind = 'file' "
                      "AND detail LIKE '%(deleted%' ORDER BY time, id").fetchall()
    if rows:
        files = len({(row["evidence_id"], row["record"]) for row in rows})
        yield ("info", "Deleted files are still listed on the disk", "",
               f"Deleted entries: {files}. The contents may be recoverable.", [row["id"] for row in rows])


def address_in_several_sources(db, flagged):
    """An address that a rule has flagged and that appears in more than one evidence file."""
    for address in sorted(flagged):
        rows = db.execute("SELECT id, evidence_id FROM events WHERE actor = ? ORDER BY time, id",
                          (address,)).fetchall()
        sources = {row["evidence_id"] for row in rows}
        if len(sources) > 1:
            yield ("high", f"{address} appears in {len(sources)} evidence files", "",
                   "The same flagged address shows up in separate sources, which links the activity.",
                   [row["id"] for row in rows])


def run_rules(db):
    found = []
    for rule in (password_guessing, sql_injection, directory_scan, program_downloads, deleted_files):
        found.extend(rule(db))
    flagged = set()
    for _, _, technique, _, ids in found:
        if technique:
            flagged.add(db.execute("SELECT actor FROM events WHERE id = ?", (ids[0],)).fetchone()[0])
    found.extend(address_in_several_sources(db, flagged))

    order = ["high", "medium", "low", "info"]
    with db:
        db.execute("DELETE FROM finding_events")
        db.execute("DELETE FROM findings")
        for severity, title, technique, detail, ids in sorted(found, key=lambda f: order.index(f[0])):
            finding = db.execute(
                "INSERT INTO findings (severity, title, technique, detail) VALUES (?, ?, ?, ?)",
                (severity, title, technique, detail)).lastrowid
            db.executemany("INSERT INTO finding_events VALUES (?, ?)", [(finding, i) for i in ids])
    return len(found)
