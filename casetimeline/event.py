"""The one event format that every parser produces."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo

UNIX_START = datetime(1970, 1, 1, tzinfo=timezone.utc)
CHROME_START = datetime(1601, 1, 1, tzinfo=timezone.utc)
APPLE_START = datetime(2001, 1, 1, tzinfo=timezone.utc)


@dataclass
class Event:
    time: datetime        # always has a time zone
    kind: str             # login, web, browser, download, message, call, photo or file
    action: str           # what happened, for example "failed" or "visited"
    actor: str            # IP address, phone number or similar, if there is one
    detail: str
    record: str           # where to find it in the evidence, for example "line 12"


@dataclass
class Context:
    """Settings a parser needs that are not in the evidence itself."""
    year: int
    zone: tzinfo
    notes: list = field(default_factory=list)


def from_unix(seconds):
    return UNIX_START + timedelta(seconds=seconds)


def from_chrome(microseconds):
    return CHROME_START + timedelta(microseconds=microseconds)


def from_apple(value):
    # Since iOS 11, message times are in nanoseconds. Older ones are in seconds.
    if value > 1_000_000_000_000:
        value /= 1_000_000_000
    return APPLE_START + timedelta(seconds=value)
