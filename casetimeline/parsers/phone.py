"""Android and iPhone messages and calls from a file system extraction."""
from ..event import Event, from_apple, from_unix
from .sqlite_copy import open_copy

SMS = {1: "received", 2: "sent", 3: "draft"}
CALLS = {1: "incoming", 2: "outgoing", 3: "missed", 5: "rejected", 6: "blocked"}


def android_sms(path, context):
    with open_copy(path) as db:
        for row, when, number, kind, body in db.execute(
                "SELECT _id, date, address, type, body FROM sms"):
            yield Event(from_unix(when / 1000), "message", SMS.get(kind, f"type {kind}"),
                        number or "", body or "", f"sms row {row}")


def android_calls(path, context):
    with open_copy(path) as db:
        for row, when, number, kind, length in db.execute(
                "SELECT _id, date, number, type, duration FROM calls"):
            yield Event(from_unix(when / 1000), "call", CALLS.get(kind, f"type {kind}"),
                        number or "", f"{length or 0} seconds", f"calls row {row}")


def ios_messages(path, context):
    with open_copy(path) as db:
        for row, when, number, sent, body in db.execute(
                "SELECT m.ROWID, m.date, h.id, m.is_from_me, m.text "
                "FROM message m LEFT JOIN handle h ON m.handle_id = h.ROWID"):
            yield Event(from_apple(when), "message", "sent" if sent else "received",
                        number or "", body or "[no plain text stored]", f"message row {row}")


def ios_calls(path, context):
    with open_copy(path) as db:
        for row, when, number, outgoing, answered, length in db.execute(
                "SELECT Z_PK, ZDATE, ZADDRESS, ZORIGINATED, ZANSWERED, ZDURATION FROM ZCALLRECORD"):
            if isinstance(number, bytes):
                number = number.decode("utf-8", "replace")
            action = "outgoing" if outgoing else "incoming" if answered else "missed"
            yield Event(from_apple(when), "call", action, number or "",
                        f"{length or 0:.0f} seconds", f"ZCALLRECORD row {row}")
