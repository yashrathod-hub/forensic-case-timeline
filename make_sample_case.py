"""Create sample_evidence: a made-up case with known answers.

Story: 203.0.113.7 looks for hidden pages on a small company's web server, tries
SQL injection, guesses the "backup" password and logs in. A backup file is
created and then deleted. The same day, a member of staff downloads a program.
All names, numbers and addresses are invented.
"""
import os
import sqlite3
import struct
import sys
from datetime import datetime, timedelta, timezone

DAY = datetime(2026, 12, 1, tzinfo=timezone.utc)
ATTACKER, STAFF = "203.0.113.7", "192.0.2.20"


def at(clock):
    hours, minutes, seconds = (int(part) for part in clock.split(":"))
    return DAY + timedelta(hours=hours, minutes=minutes, seconds=seconds)


def chrome_time(clock):
    return int((at(clock) - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 1_000_000


def apple_time(clock):
    return int((at(clock) - datetime(2001, 1, 1, tzinfo=timezone.utc)).total_seconds())


def web_log():
    lines = []

    def add(clock, ip, request, status):
        when = clock if isinstance(clock, datetime) else at(clock)
        lines.append(f'{ip} - - [{when:%d/%b/%Y:%H:%M:%S} +0000] "{request}" {status} 512 "-" "Mozilla/5.0"')

    for hour in range(8, 17):
        for minute in range(0, 60, 12):
            add(f"{hour:02d}:{minute:02d}:30", STAFF, "GET /orders HTTP/1.1", 200)
    for number in range(40):
        add(at("09:02:00") + timedelta(seconds=number * 2), ATTACKER, f"GET /hidden{number}.php HTTP/1.1", 404)
    for number, request in enumerate(("GET /item?id=1%27 HTTP/1.1",
                                      "GET /item?id=1%27+OR+%271%27=%271 HTTP/1.1",
                                      "GET /item?id=1+UNION+SELECT+name,pass+FROM+users HTTP/1.1")):
        add(at("09:10:00") + timedelta(seconds=number * 20), ATTACKER, request, 500 if number == 0 else 200)
    return "\n".join(sorted(lines, key=lambda line: line.split("[")[1])) + "\n"


def auth_log():
    def line(when, text):
        return f"{when:%b %d %H:%M:%S} server sshd[812]: {text}"

    lines = [line(at("08:55:10"), f"Accepted publickey for maya from {STAFF} port 51000 ssh2")]
    for number in range(12):
        user = "invalid user admin" if number < 4 else "backup"
        lines.append(line(at("09:20:00") + timedelta(seconds=number * 5),
                          f"Failed password for {user} from {ATTACKER} port {50000 + number} ssh2"))
    lines.append(line(at("09:21:15"), f"Accepted password for backup from {ATTACKER} port 50020 ssh2"))
    return "\n".join(lines) + "\n"


def body_file():
    def line(name, *clocks):
        times = "|".join(str(int(at(clock).timestamp())) for clock in clocks)
        return f"0|{name}|1234|r/rrw-r--r--|0|0|48213|{times}"

    return "\n".join([
        line("/var/www/html/index.php", "08:00:00", "07:30:00", "07:30:00", "07:30:00"),
        line("/tmp/customers.zip (deleted)", "09:31:40", "09:28:12", "09:33:05", "09:28:12"),
    ]) + "\n"


def photo():
    """A JPEG header with Exif data. It holds no picture."""
    def entry(tag, kind, count, value):
        return struct.pack("<HHI", tag, kind, count) + value.ljust(4, b"\0")

    def offset(number):
        return struct.pack("<I", number)

    model, taken, zone = b"Sample Phone\0", b"2026:12:01 12:40:00\0", b"+00:00\0"
    latitude = struct.pack("<6I", 51, 1, 30, 1, 0, 1)
    longitude = struct.pack("<6I", 0, 1, 7, 1, 30, 1)
    main, extra, gps, data = 8, 50, 80, 134
    model_at = data
    taken_at = model_at + len(model)
    zone_at = taken_at + len(taken)
    latitude_at = zone_at + len(zone)
    longitude_at = latitude_at + len(latitude)
    tiff = b"II*\0" + offset(main)
    tiff += struct.pack("<H", 3) + entry(0x0110, 2, len(model), offset(model_at))
    tiff += entry(0x8769, 4, 1, offset(extra)) + entry(0x8825, 4, 1, offset(gps)) + bytes(4)
    tiff += struct.pack("<H", 2) + entry(0x9003, 2, len(taken), offset(taken_at))
    tiff += entry(0x9011, 2, len(zone), offset(zone_at)) + bytes(4)
    tiff += struct.pack("<H", 4) + entry(1, 2, 2, b"N\0") + entry(2, 5, 3, offset(latitude_at))
    tiff += entry(3, 2, 2, b"W\0") + entry(4, 5, 3, offset(longitude_at)) + bytes(4)
    tiff += model + taken + zone + latitude + longitude
    body = b"Exif\0\0" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(body) + 2) + body + b"\xff\xd9"


def databases():
    def ms(clock):
        return int(at(clock).timestamp()) * 1000

    return {
        "laptop/Chrome/History": f"""
            CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
            CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, tab_url TEXT);
            INSERT INTO urls VALUES (1, 'https://mail.example.com/inbox', 'Inbox'),
                                    (2, 'https://files.example.net/invoice', 'Invoice download');
            INSERT INTO visits VALUES (1, 1, {chrome_time('10:58:00')}), (2, 2, {chrome_time('11:02:10')});
            INSERT INTO downloads VALUES (1, 'C:\\Users\\sam\\Downloads\\invoice_viewer.exe',
                                          {chrome_time('11:02:31')}, 'https://files.example.net/invoice');""",
        "laptop/Firefox/places.sqlite": f"""
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT);
            CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
            INSERT INTO moz_places VALUES (1, 'https://search.example.org/?q=invoice+viewer', NULL);
            INSERT INTO moz_historyvisits VALUES (1, 1, {ms('11:10:05') * 1000});""",
        "android/mmssms.db": f"""
            CREATE TABLE sms (_id INTEGER PRIMARY KEY, address TEXT, date INTEGER, type INTEGER, body TEXT);
            INSERT INTO sms VALUES (1, '+447700900101', {ms('11:15:00')}, 2, 'I opened the invoice but nothing happened'),
                                   (2, '+447700900101', {ms('11:16:20')}, 1, 'Do not open it again, calling you');""",
        "android/calllog.db": f"""
            CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER);
            INSERT INTO calls VALUES (1, '+447700900101', {ms('11:16:45')}, 184, 1);""",
        "iphone/sms.db": f"""
            CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
            CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, handle_id INTEGER, date INTEGER, is_from_me INTEGER);
            INSERT INTO handle VALUES (1, '+447700900103');
            INSERT INTO message VALUES (1, 'Is the shop website slow for you?', 1, {apple_time('09:06:00')}000000000, 0);""",
        "iphone/CallHistory.storedata": f"""
            CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZADDRESS TEXT, ZDATE REAL, ZDURATION REAL,
                                      ZORIGINATED INTEGER, ZANSWERED INTEGER);
            INSERT INTO ZCALLRECORD VALUES (1, '+447700900103', {apple_time('09:45:00')}, 0, 0, 0);""",
    }


def build(folder):
    files = {"server/access.log": web_log().encode(), "server/auth.log": auth_log().encode(),
             "server/disk.body": body_file().encode(), "iphone/IMG_0042.jpg": photo(),
             "notes.txt": b"Collected on 2 December 2026 (made-up case)\n"}
    for name, content in files.items():
        path = os.path.join(folder, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)
    for name, script in databases().items():
        path = os.path.join(folder, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        db = sqlite3.connect(path)
        db.executescript(script)
        db.close()


if __name__ == "__main__":
    target = "sample_evidence"
    if os.path.exists(target):
        sys.exit(f"{target} already exists")
    build(target)
    print(f"Created {target}")
