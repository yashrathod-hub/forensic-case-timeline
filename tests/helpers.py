import os
import tempfile
import unittest
from datetime import timezone

from casetimeline.rules import run_rules
from casetimeline.store import create_case


class CaseTest(unittest.TestCase):
    """Gives each test an empty evidence folder and closes everything afterwards."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = temporary.name
        self.evidence = os.path.join(self.root, "evidence")
        self.case = os.path.join(self.root, "case.db")
        os.mkdir(self.evidence)

    def write(self, name, content):
        path = os.path.join(self.evidence, name)
        with open(path, "wb") as handle:
            handle.write(content if isinstance(content, bytes) else content.encode())
        return path

    def build(self, zone=timezone.utc):
        db = create_case(self.case, self.evidence, 2026, zone, str(zone))
        self.addCleanup(db.close)
        run_rules(db)
        return db

    def titles(self, db):
        return [row["title"] for row in db.execute("SELECT title FROM findings ORDER BY id")]


def web(ip, request, status=200, clock="09:00:00"):
    return f'{ip} - - [01/Dec/2026:{clock} +0000] "{request}" {status} 10 "-" "-"\n'


def ssh(clock, result, ip="203.0.113.7", user="root"):
    return f"Dec  1 {clock} host sshd[1]: {result} password for {user} from {ip} port 1 ssh2\n"
