"""Linux SSH logins and Apache or nginx access logs."""
import re
from datetime import datetime, timezone

from ..event import Event

SSH = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ sshd(?:-session)?\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port \d+")
WEB = re.compile(
    r'^(?P<ip>\S+) \S+ .+? \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\S+)')


def ssh_time(text, context):
    if text[0].isdigit():                                  # newer systems: full ISO time
        when = datetime.fromisoformat(text)
        return when if when.tzinfo else when.replace(tzinfo=context.zone)
    when = datetime.strptime(f"{context.year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    return when.replace(tzinfo=context.zone)


def ssh(path, context):
    with open(path, encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            match = SSH.match(line)
            if match:
                yield Event(ssh_time(match["time"], context), "login", match["result"].lower(),
                            match["ip"], f"user {match['user']} ({match['method']})",
                            f"line {number}")


def web(path, context):
    skipped = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            match = WEB.match(line)
            try:
                when = datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z")
            except (TypeError, ValueError):                # no match, or a damaged time
                skipped += bool(line.strip())
                continue
            yield Event(when.astimezone(timezone.utc), "web", match["status"], match["ip"],
                        match["request"], f"line {number}")
    if skipped:
        context.notes.append(f"{skipped} lines could not be read")
