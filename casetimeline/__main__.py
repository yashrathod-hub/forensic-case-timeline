"""Command line for casetimeline. Run: python -m casetimeline --help"""
import argparse
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .report import write_csv, write_html
from .rules import run_rules
from .store import create_case, open_case, verify


def find_zone(name):
    if name.upper() == "UTC":
        return timezone.utc
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"unknown time zone: {name}. On Windows, run: pip install tzdata") from None


def show_findings(db):
    for row in db.execute("SELECT * FROM findings ORDER BY id"):
        technique = f" [{row['technique']}]" if row["technique"] else ""
        print(f"  {row['severity']:<6}  {row['title']}{technique}")


def run(args):
    if args.command == "new":
        zone = find_zone(args.timezone)
        with closing(create_case(args.case, args.evidence, args.year, zone, args.timezone)) as db:
            run_rules(db)
            for row in db.execute("SELECT e.path, e.parser, e.note, COUNT(v.id) AS events FROM evidence e "
                                  "LEFT JOIN events v ON v.evidence_id = e.id GROUP BY e.id ORDER BY e.path"):
                note = row["note"] or ("" if row["parser"] else "not a supported file, hashed only")
                print(f"{row['events']:>6} events  {row['path']}" + (f"  ({note})" if note else ""))
            print("\nFindings:")
            show_findings(db)
        return 0

    with closing(open_case(args.case)) as db:
        if args.command == "report":
            write_html(db, args.output)
            print(f"Report saved to {args.output}")
        elif args.command == "export":
            write_csv(db, args.output)
            print(f"Timeline saved to {args.output}")
        elif args.command == "query":
            db.execute("PRAGMA query_only = ON")           # a query cannot change the case
            cursor = db.execute(args.sql)
            print("\t".join(column[0] for column in cursor.description or []))
            for row in cursor:
                print("\t".join(str(value) for value in row))
        elif args.command == "verify":
            problems = verify(db, args.evidence)
            print("\n".join(problems) if problems else "OK: the evidence matches the recorded hashes")
            return 1 if problems else 0
    return 0


def main(arguments=None):
    parser = argparse.ArgumentParser(prog="casetimeline", description="Build one timeline from digital evidence.")
    commands = parser.add_subparsers(dest="command", required=True)

    new = commands.add_parser("new", help="read an evidence folder into a new case")
    new.add_argument("case", help="case file to create, for example case.db")
    new.add_argument("evidence", help="folder of evidence")
    new.add_argument("--timezone", default="UTC", help="zone for logs and photos that do not store one")
    new.add_argument("--year", type=int, default=datetime.now().year, help="year for logs that do not store one")

    for name, output in (("report", "HTML report"), ("export", "CSV timeline")):
        command = commands.add_parser(name, help=f"write the {output}")
        command.add_argument("case")
        command.add_argument("output")

    query = commands.add_parser("query", help="run an SQL query on the case")
    query.add_argument("case")
    query.add_argument("sql")

    check = commands.add_parser("verify", help="check that the evidence has not changed")
    check.add_argument("case")
    check.add_argument("--evidence", help="evidence folder, if it has moved")

    try:
        return run(parser.parse_args(arguments))
    except (ValueError, OSError, sqlite3.Error) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
