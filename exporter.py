"""Secure export engine for the Cybersecurity Club membership app.

M1 (primary): explicit allowlist. Export objects are built from scratch using
only the approved fields in ROOT_KEYS / MEMBER_KEYS / REGISTRATION_KEYS.
M2 (supporting): ownership predicate. Export queries filter
registrations.member_id = authenticated_member_id, and the identity always
comes from the server session, never from browser input.

The three broken modes exist only for the local CLI demonstration. The web
route always uses mode="secure".
"""
import re
import sqlite3
from datetime import datetime, timezone

ROOT_KEYS = ["schema_version", "exported_at", "member", "registrations"]
MEMBER_KEYS = ["name", "email", "major", "graduation_year"]
REGISTRATION_KEYS = ["event_title", "event_start", "registered_at", "status"]

# Internal columns that must never appear in a secure export.
INTERNAL_MEMBER_FIELDS = [
    "id", "password_hash", "admin_notes", "account_flags", "analytics_id",
]
INTERNAL_REGISTRATION_FIELDS = [
    "id", "member_id", "event_id", "cancelled_at", "internal_note",
]

MODES = ("secure", "broken_full_fields", "broken_shared_event", "broken_all")

_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def now_iso():
    """Current UTC time, ISO 8601 with second precision and a Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_export(doc):
    """Check an export document against the exact contract. Fail closed.

    Raises ValueError with a message describing the first violation.
    Rejects unknown keys at any depth, wrong types, bad timestamps, invalid
    status values, and null fields. A boolean graduation_year is rejected
    even though bool is a subclass of int in Python.
    """
    if not isinstance(doc, dict):
        raise ValueError("export is not an object")
    # JSON objects are unordered: compare key SETS, not key order.
    if sorted(doc.keys()) != sorted(ROOT_KEYS):
        raise ValueError(f"root keys must be exactly {ROOT_KEYS}, got {sorted(doc.keys())}")
    if doc["schema_version"] != "1.0":
        raise ValueError("schema_version must be the string '1.0'")
    if not isinstance(doc["exported_at"], str) or not _TS_RE.match(doc["exported_at"]):
        raise ValueError("exported_at must be a UTC ISO 8601 timestamp with Z")
    member = doc["member"]
    if not isinstance(member, dict) or sorted(member.keys()) != sorted(MEMBER_KEYS):
        raise ValueError(f"member keys must be exactly {MEMBER_KEYS}")
    for key in ("name", "email", "major"):
        if not isinstance(member[key], str) or member[key] == "":
            raise ValueError(f"member.{key} must be a non-empty string")
    gy = member["graduation_year"]
    if isinstance(gy, bool) or not isinstance(gy, int):
        raise ValueError("member.graduation_year must be an integer, not a boolean")
    if not 2000 <= gy <= 2100:
        raise ValueError("member.graduation_year out of range")
    regs = doc["registrations"]
    if not isinstance(regs, list):
        raise ValueError("registrations must be an array")
    for i, reg in enumerate(regs):
        if not isinstance(reg, dict) or sorted(reg.keys()) != sorted(REGISTRATION_KEYS):
            raise ValueError(f"registrations[{i}] keys must be exactly {REGISTRATION_KEYS}")
        for key in ("event_title", "event_start", "registered_at"):
            if not isinstance(reg[key], str) or reg[key] == "":
                raise ValueError(f"registrations[{i}].{key} must be a non-empty string")
        if not _TS_RE.match(reg["event_start"]) or not _TS_RE.match(reg["registered_at"]):
            raise ValueError(f"registrations[{i}] timestamps must be UTC ISO 8601 with Z")
        if reg["status"] not in ("active", "cancelled"):
            raise ValueError(f"registrations[{i}].status must be active or cancelled")
    return True


def get_member_by_email(conn, email):
    row = conn.execute(
        "SELECT id, name, email, major, graduation_year FROM members "
        "WHERE lower(email) = lower(?)",
        (email.strip(),),
    ).fetchone()
    return dict(row) if row else None


def get_member_by_id(conn, member_id):
    row = conn.execute(
        "SELECT id, name, email, major, graduation_year FROM members WHERE id = ?",
        (member_id,),
    ).fetchone()
    return dict(row) if row else None


def _secure_rows(conn, member_id):
    """M2: only rows owned by the authenticated member, ordered by time."""
    return conn.execute(
        "SELECT e.title AS event_title, e.starts_at AS event_start, "
        "r.registered_at, "
        "CASE WHEN r.cancelled_at IS NULL THEN 'active' ELSE 'cancelled' END AS status "
        "FROM registrations AS r "
        "JOIN events AS e ON e.id = r.event_id "
        "WHERE r.member_id = ? "
        "ORDER BY r.registered_at ASC, r.id ASC",
        (member_id,),
    ).fetchall()


def _shared_event_rows(conn, member_id):
    """Intentionally wrong selection (broken modes only): any registration for
    an event the member joined, regardless of owner. Treats common event
    membership as authority over every registration for that event."""
    return conn.execute(
        "SELECT e.title AS event_title, e.starts_at AS event_start, "
        "r.registered_at, "
        "CASE WHEN r.cancelled_at IS NULL THEN 'active' ELSE 'cancelled' END AS status, "
        "r.id, r.member_id, r.event_id, r.cancelled_at, r.internal_note "
        "FROM registrations AS r "
        "JOIN events AS e ON e.id = r.event_id "
        "WHERE EXISTS (SELECT 1 FROM registrations AS mine "
        "              WHERE mine.member_id = ? AND mine.event_id = r.event_id) "
        "ORDER BY r.registered_at ASC, r.id ASC",
        (member_id,),
    ).fetchall()


def _allowlist_member(row):
    """M1: build the member object from the approved list only."""
    return {
        "name": row["name"],
        "email": row["email"],
        "major": row["major"],
        "graduation_year": row["graduation_year"],
    }


def _allowlist_registration(row):
    """M1: build each registration object from the approved list only."""
    return {
        "event_title": row["event_title"],
        "event_start": row["event_start"],
        "registered_at": row["registered_at"],
        "status": row["status"],
    }


def build_export(conn, member_id, mode="secure", exported_at=None):
    """Build the export document for one member under the given mode.

    mode="secure" is the only mode the web route uses. The broken modes are
    for the local CLI demonstration only.
    """
    if mode not in MODES:
        raise ValueError(f"unknown export mode: {mode!r}")
    if exported_at is None:
        exported_at = now_iso()

    if mode in ("secure", "broken_full_fields"):
        # Ownership is correct in both of these modes; only the serializer differs.
        member_row = conn.execute(
            "SELECT * FROM members WHERE id = ?", (member_id,)
        ).fetchone()
        if member_row is None:
            raise LookupError("member not found")
        reg_rows = conn.execute(
            "SELECT r.*, e.title AS event_title, e.starts_at AS event_start, "
            "CASE WHEN r.cancelled_at IS NULL THEN 'active' ELSE 'cancelled' END AS status "
            "FROM registrations AS r "
            "JOIN events AS e ON e.id = r.event_id "
            "WHERE r.member_id = ? "
            "ORDER BY r.registered_at ASC, r.id ASC",
            (member_id,),
        ).fetchall()
    else:
        # broken_shared_event / broken_all: wrong row selection.
        member_row = conn.execute(
            "SELECT * FROM members WHERE id = ?", (member_id,)
        ).fetchone()
        if member_row is None:
            raise LookupError("member not found")
        reg_rows = _shared_event_rows(conn, member_id)

    if mode in ("secure", "broken_shared_event"):
        # M1: allowlist construction.
        member = _allowlist_member(member_row)
        registrations = [_allowlist_registration(r) for r in reg_rows]
    else:
        # Broken serializer: dump the full record, internal fields included.
        member = dict(member_row)
        registrations = [dict(r) for r in reg_rows]

    doc = {
        "schema_version": "1.0",
        "exported_at": exported_at,
        "member": member,
        "registrations": registrations,
    }
    if mode == "secure":
        validate_export(doc)
    return doc
