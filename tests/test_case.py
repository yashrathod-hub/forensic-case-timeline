import contextlib
import csv
import io
import os
import re
import unittest

from casetimeline.__main__ import main
from casetimeline.report import write_csv, write_html
from casetimeline.store import create_case, verify
from make_sample_case import build
from tests.helpers import CaseTest, web


class CaseTests(CaseTest):
    def test_sample_case_gives_the_known_answers(self):
        build(self.evidence)
        db = self.build()
        self.assertEqual(self.titles(db), [
            "Login from 203.0.113.7 after password guessing",
            "SQL injection attempts from 203.0.113.7",
            "203.0.113.7 appears in 2 evidence files",
            "Password guessing from 203.0.113.7",
            "Search for hidden pages from 203.0.113.7",
            "Program or script downloaded in a browser",
            "Deleted files are still listed on the disk"])
        times = dict(db.execute("SELECT kind || ' ' || action, time FROM events WHERE kind != 'web'").fetchall())
        self.assertEqual(times["download started"], "2026-12-01T11:02:31Z")
        self.assertEqual(times["photo taken"], "2026-12-01T12:40:00Z")
        self.assertEqual(times["call missed"], "2026-12-01T09:45:00Z")
        self.assertIn("51.50000, -0.12500",
                      db.execute("SELECT detail FROM events WHERE kind = 'photo'").fetchone()[0])

    def test_building_a_case_does_not_change_the_evidence(self):
        build(self.evidence)
        db = self.build()
        self.assertEqual(verify(db), [])

    def test_verify_finds_changed_missing_and_new_files(self):
        for name in ("a.txt", "b.txt"):
            self.write(name, "original")
        db = self.build()
        self.write("a.txt", "0riginal")
        os.remove(os.path.join(self.evidence, "b.txt"))
        self.write("c.txt", "")
        self.assertEqual(verify(db), ["changed: a.txt", "missing: b.txt", "new: c.txt"])

    def test_case_cannot_be_saved_inside_the_evidence(self):
        with self.assertRaises(ValueError):
            create_case(os.path.join(self.evidence, "case.db"), self.evidence, 2026, None, "UTC")
        self.assertEqual(os.listdir(self.evidence), [])

    def test_report_escapes_text_from_the_evidence(self):
        attack = "<script>alert(1)</script>"
        self.write("access.log", web("192.0.2.1", f"GET /{attack} HTTP/1.1"))
        output = os.path.join(self.root, "report.html")
        write_html(self.build(), output)
        with open(output, encoding="utf-8") as handle:
            page = handle.read()
        self.assertNotIn(attack, page)
        self.assertIn("&lt;script&gt;alert(1)", page)
        self.assertEqual(len(re.findall(r"<script", page)), 1)

    def test_csv_text_cannot_run_as_a_formula(self):
        self.write("disk.body", "0|=1+1|5|r/r|0|0|10|0|1796126400|0|0\n")
        output = os.path.join(self.root, "timeline.csv")
        write_csv(self.build(), output)
        with open(output, encoding="utf-8-sig", newline="") as handle:
            self.assertEqual(list(csv.reader(handle))[1][4], "'=1+1, 10 bytes")

    def test_empty_folder_and_command_line(self):
        output = os.path.join(self.root, "report.html")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["new", self.case, self.evidence]), 0)
            self.assertEqual(main(["report", self.case, output]), 0)
            self.assertEqual(main(["verify", self.case]), 0)
            self.assertEqual(main(["query", self.case, "DELETE FROM evidence"]), 2)
            self.assertEqual(main(["new", self.case, self.evidence]), 2)      # already exists


if __name__ == "__main__":
    unittest.main()
