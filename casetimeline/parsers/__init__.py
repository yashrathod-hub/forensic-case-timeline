"""Choose the right parser for an evidence file.

To support a new kind of file, write a function that takes (path, context) and
yields Event objects, then add its file name to `find_parser`.
"""
import re

from . import bodyfile, browser, logs, phone, photo

EXACT = {
    "History": browser.chrome,
    "places.sqlite": browser.firefox,
    "mmssms.db": phone.android_sms,
    "calllog.db": phone.android_calls,
    "sms.db": phone.ios_messages,
    "CallHistory.storedata": phone.ios_calls,
}
PATTERNS = [
    (re.compile(r"(auth\.log|secure)(\.\d+)?"), logs.ssh),
    (re.compile(r"(.*[._-])?access[._]log(\.\d+)?"), logs.web),
    (re.compile(r"(?i).*\.jpe?g"), photo.jpeg),
    (re.compile(r"(?i)(.*\.)?body(file)?(\.txt)?"), bodyfile.bodyfile),
]


def find_parser(name):
    if name in EXACT:
        return EXACT[name]
    for pattern, parser in PATTERNS:
        if pattern.fullmatch(name):
            return parser
    return None
