"""Local CLI demonstration of the export modes (classroom experiment only).

Usage:
    python3 broken.py secure alex@example.test
    python3 broken.py broken_full_fields alex@example.test
    python3 broken.py broken_shared_event alex@example.test
    python3 broken.py broken_all alex@example.test
    python3 broken.py secure alex@example.test --db /path/to/club.db
    python3 broken.py secure alex@example.test --out evidence/alex-secure.json

The CLI prints the JSON export for the given seeded member under the given
mode. It opens the database read-only and never mutates it. The member is
chosen by the operator for the experiment; this is NOT a member permission.
The web route always uses mode "secure" and resolves identity only from the
authenticated session.

Modes:
    secure               M1 allowlist + M2 ownership predicate (the real app)
    broken_full_fields   M1 removed: own rows, but internal fields leak
    broken_shared_event  M2 removed: approved fields, but another member's
                         registrations leak in
    broken_all           both removed: internal fields AND foreign rows leak
"""
import argparse
import json
import os
import sqlite3
import sys

from exporter import MODES, build_export, get_member_by_email

DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "club.db")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Run an export mode for a seeded member (local demo only).")
    parser.add_argument("mode", choices=MODES, help="export mode to demonstrate")
    parser.add_argument("member", help="seeded member email, e.g. alex@example.test")
    parser.add_argument("--db", default=DEFAULT_DB, help="SQLite database file")
    parser.add_argument("--out", default=None, help="also write the JSON to this file")
    args = parser.parse_args(argv)

    if not os.path.exists(args.db):
        print(f"error: database not found: {args.db}\nrun: python3 seed.py",
              file=sys.stderr)
        return 1
    conn = sqlite3.connect(f"file:{os.path.abspath(args.db)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        member = get_member_by_email(conn, args.member)
        if member is None:
            print(f"error: no seeded member {args.member!r}", file=sys.stderr)
            return 1
        doc = build_export(conn, member["id"], mode=args.mode)
    finally:
        conn.close()
    text = json.dumps(doc, indent=2)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
