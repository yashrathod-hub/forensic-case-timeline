import os
import sqlite3
import unittest
from datetime import timedelta, timezone

from casetimeline.event import from_apple, from_chrome
from casetimeline.parsers import find_parser
from tests.helpers import CaseTest, ssh, web


class ParserTests(CaseTest):
    def test_file_names(self):
        for name in ("History", "places.sqlite", "auth.log", "auth.log.1", "secure", "access.log",
                     "site_access.log.2", "a.JPG", "disk.body", "bodyfile.txt"):
            self.assertIsNotNone(find_parser(name), name)
        for name in ("notes.txt", "History.txt", "antibody", "access.log.gz"):
            self.assertIsNone(find_parser(name), name)

    def test_time_formats(self):
        self.assertEqual(from_chrome(11_644_473_600_000_000).isoformat(), "1970-01-01T00:00:00+00:00")
        self.assertEqual(from_apple(800_000_000), from_apple(800_000_000_000_000_000))

    def test_local_log_time_is_changed_to_utc(self):
        self.write("auth.log", ssh("09:00:00", "Failed"))
        db = self.build(timezone(timedelta(hours=5, minutes=30)))
        self.assertEqual(db.execute("SELECT time FROM events").fetchone()[0], "2026-12-01T03:30:00Z")

    def test_iso_ssh_time_keeps_its_own_zone(self):
        self.write("auth.log", "2026-12-01T09:00:00.123456+01:00 host sshd[1]: "
                               "Failed password for root from 192.0.2.1 port 1 ssh2\n")
        self.assertEqual(self.build().execute("SELECT time FROM events").fetchone()[0], "2026-12-01T08:00:00Z")

    def test_web_log_counts_lines_it_cannot_read(self):
        self.write("access.log", web("192.0.2.1", 'GET /a\\"b HTTP/1.1') + "damaged line\n")
        db = self.build()
        self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertIn("1 lines", db.execute("SELECT note FROM evidence").fetchone()[0])

    def test_body_file_name_can_contain_a_bar(self):
        self.write("disk.body", "0|/a|b.txt|5|r/r|0|0|10|0|1796126400|1796126400|0\n")
        rows = self.build().execute("SELECT action, detail FROM events").fetchall()
        self.assertEqual([tuple(row) for row in rows], [("modified, changed", "/a|b.txt, 10 bytes")])

    def test_records_still_in_the_wal_file_are_read(self):
        db = sqlite3.connect(os.path.join(self.evidence, "mmssms.db"))
        self.addCleanup(db.close)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE sms (_id INTEGER, address TEXT, date INTEGER, type INTEGER, body TEXT)")
        db.execute("INSERT INTO sms VALUES (1, '1', 1796126400000, 1, 'recent')")
        db.commit()
        self.assertEqual(self.build().execute("SELECT detail FROM events").fetchone()[0], "recent")

    def test_damaged_files_are_noted_and_do_not_stop_the_case(self):
        for name in ("sms.db", "History", "places.sqlite"):
            self.write(name, b"not a database" * 200)
        self.write("cut.jpg", b"\xff\xd8\xff\xe1\x00\x20Exif\0\0II*\0\x08\0\0\0\xff\xff")
        self.write("empty.jpg", b"")
        self.write("auth.log", ssh("09:00:00", "Failed"))
        db = self.build()
        self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM evidence WHERE note != ''").fetchone()[0], 5)


if __name__ == "__main__":
    unittest.main()
