"""Create and seed the Cybersecurity Club database with fictional fixtures.

Usage:
    python3 seed.py                 # create club.db next to this file
    python3 seed.py --db path.db    # create a database at the given path
    python3 seed.py --reset         # delete an existing database and reseed it

The seed refuses to overwrite an existing database unless --reset is given.
All data is fictional. All email addresses use example.test. The demo
password is the same for every seeded member and is documented in README.md.
"""
import argparse
import os
import sqlite3
import sys

from werkzeug.security import generate_password_hash

DEMO_PASSWORD = "ClubDemo-2026!"

SCHEMA = """
CREATE TABLE members (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    major TEXT NOT NULL,
    graduation_year INTEGER NOT NULL CHECK (graduation_year BETWEEN 2000 AND 2100),
    password_hash TEXT NOT NULL,
    admin_notes TEXT NOT NULL DEFAULT '',
    account_flags TEXT NOT NULL DEFAULT '[]',
    analytics_id TEXT NOT NULL UNIQUE
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    starts_at TEXT NOT NULL,
    location TEXT NOT NULL,
    capacity INTEGER NOT NULL CHECK (capacity BETWEEN 1 AND 500),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))
);
CREATE TABLE registrations (
    id INTEGER PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES members(id),
    event_id INTEGER NOT NULL REFERENCES events(id),
    registered_at TEXT NOT NULL,
    cancelled_at TEXT,
    internal_note TEXT NOT NULL DEFAULT '',
    UNIQUE (member_id, event_id)
);
CREATE INDEX idx_reg_member ON registrations(member_id);
CREATE INDEX idx_reg_event ON registrations(event_id);
"""

# (name, email, major, graduation_year, admin_notes, account_flags, analytics_id)
MEMBERS = [
    ("Alex Morgan", "alex@example.test", "Computer Science", 2027,
     "SENTINEL-ALEX-ADMIN-NOTE-7Q2", '["needs-advisor-review"]',
     "SENTINEL-ALEX-ANALYTICS-9X4"),
    ("Jordan Lee", "jordan@example.test", "Information Systems", 2026,
     "SENTINEL-JORDAN-ADMIN-NOTE-3K8", '[]',
     "SENTINEL-JORDAN-ANALYTICS-5M1"),
    ("Casey Rivera", "casey@example.test", "Cybersecurity", 2028,
     "SENTINEL-CASEY-ADMIN-NOTE-1P6", '["alumni-mentor"]',
     "SENTINEL-CASEY-ANALYTICS-2D9"),
    ("Taylor Chen", "taylor@example.test", "Data Science", 2027,
     "SENTINEL-TAYLOR-ADMIN-NOTE-4Z7", '[]',
     "SENTINEL-TAYLOR-ANALYTICS-6V3"),
]

# (title, description, starts_at, location, capacity, is_active)
EVENTS = [
    ("Secure Web Workshop",
     "Hands-on workshop on web security basics.",
     "2026-12-05T18:00:00Z", "Woodward Hall 130", 20, 1),
    ("Intro to Cryptography",
     "First look at ciphers, hashes, and key exchange.",
     "2026-12-08T18:00:00Z", "Cone Center 210", 25, 1),
    ("Fall CTF Kickoff",
     "Past capture-the-flag kickoff event.",
     "2026-10-15T18:00:00Z", "Student Union 340", 30, 0),
]

# (member_email, event_title, registered_at, cancelled_at, internal_note)
REGISTRATIONS = [
    ("alex@example.test", "Secure Web Workshop",
     "2026-11-01T10:00:00Z", None, "SENTINEL-ALEX-REG-NOTE-8R5"),
    ("jordan@example.test", "Secure Web Workshop",
     "2026-11-02T11:00:00Z", None, "SENTINEL-JORDAN-REG-NOTE-2W9"),
    ("casey@example.test", "Intro to Cryptography",
     "2026-11-03T12:00:00Z", None, "SENTINEL-CASEY-REG-NOTE-6T4"),
    ("casey@example.test", "Fall CTF Kickoff",
     "2026-09-20T10:00:00Z", "2026-09-25T12:00:00Z",
     "SENTINEL-CASEY-CANCELLED-NOTE-9L2"),
]


def create_and_seed(db_path):
    """Create a fresh database file and seed the fictional fixtures."""
    if os.path.exists(db_path):
        raise FileExistsError(
            f"{db_path} already exists. Delete it or run with --reset.")
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        password_hash = generate_password_hash(DEMO_PASSWORD)
        member_ids = {}
        for name, email, major, year, notes, flags, analytics in MEMBERS:
            cur = conn.execute(
                "INSERT INTO members (name, email, major, graduation_year, "
                "password_hash, admin_notes, account_flags, analytics_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, email, major, year, password_hash, notes, flags, analytics),
            )
            member_ids[email] = cur.lastrowid
        event_ids = {}
        for title, desc, starts, loc, cap, active in EVENTS:
            cur = conn.execute(
                "INSERT INTO events (title, description, starts_at, location, "
                "capacity, is_active) VALUES (?, ?, ?, ?, ?, ?)",
                (title, desc, starts, loc, cap, active),
            )
            event_ids[title] = cur.lastrowid
        for email, title, registered_at, cancelled_at, note in REGISTRATIONS:
            conn.execute(
                "INSERT INTO registrations (member_id, event_id, registered_at, "
                "cancelled_at, internal_note) VALUES (?, ?, ?, ?, ?)",
                (member_ids[email], event_ids[title], registered_at,
                 cancelled_at, note),
            )
        conn.commit()
    finally:
        conn.close()
    return db_path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Create and seed the Cybersecurity Club database.")
    parser.add_argument("--db", default=None,
                        help="database file to create (default: club.db next to seed.py)")
    parser.add_argument("--reset", action="store_true",
                        help="delete an existing database file and reseed it")
    args = parser.parse_args(argv)
    db_path = args.db or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      "club.db")
    if args.reset and os.path.exists(db_path):
        os.remove(db_path)
        print(f"removed existing {db_path}")
    try:
        create_and_seed(db_path)
    except FileExistsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"seeded {db_path}")
    print(f"members: {len(MEMBERS)}, events: {len(EVENTS)}, "
          f"registrations: {len(REGISTRATIONS)}")
    print(f"demo password for every seeded member: {DEMO_PASSWORD}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
