# Cybersecurity Club — Secure Data Export

A small Flask + SQLite membership app for a university Cybersecurity Club.
It demonstrates one security idea: a member's **Download My Data** export must
send only approved fields and only that member's own records, and it shows
exactly how the export fails when either protection is removed.

The export is **minimized, not anonymous**. It contains the member's own name
and email on purpose, because it is their own data.

## The two mechanisms

**M1 — explicit allowlist (primary).** The server builds every export object
from scratch using only a short list of approved fields. It never copies a
whole database record. If a field is not on the list, it cannot leave the
server. A blocklist would fail open when a new internal column is added;
the allowlist fails closed, so a new internal column is left out
automatically.

**M2 — ownership predicate (supporting).** Every export query filters
`registrations.member_id = authenticated_member_id`. The identity comes from
the server session, never from the browser. The request carries no member id,
so there is nothing for an attacker to change. Sharing an event is not
permission to see the other attendees.

## Exact export schema

Root keys, exactly: `schema_version` (`"1.0"`), `exported_at`,
`member`, `registrations`.

Member keys, exactly: `name`, `email`, `major`, `graduation_year`.

Each registration, exactly: `event_title`, `event_start`, `registered_at`,
`status` (`active` or `cancelled`). Timestamps are UTC ISO 8601 with a `Z`
suffix. No null fields, no unknown keys at any depth.

Example — Alex Morgan's secure export:

```json
{
  "schema_version": "1.0",
  "exported_at": "2026-11-25T15:00:00Z",
  "member": {
    "name": "Alex Morgan",
    "email": "alex@example.test",
    "major": "Computer Science",
    "graduation_year": 2027
  },
  "registrations": [{
    "event_title": "Secure Web Workshop",
    "event_start": "2026-12-05T18:00:00Z",
    "registered_at": "2026-11-01T10:00:00Z",
    "status": "active"
  }]
}
```

## Prerequisites

- Python 3.10 or newer
- pip

## Setup

```bash
git clone <repository-url>
cd cybersecurity-club-app

# Option A: virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Option B: user install (no venv)
pip install --user --break-system-packages -r requirements.txt
# Note: on this machine plain `python3` does not see --user packages unless
# PYTHONPATH is set:
export PYTHONPATH=$HOME/.local/lib/python3.12/site-packages

python3 seed.py
```

`seed.py` creates `club.db` with fictional fixtures and refuses to overwrite
an existing database. Use `python3 seed.py --reset` to rebuild it.

### Demo accounts

Every seeded member signs in with password `ClubDemo-2026!`.

| Member | Email | Registrations |
|---|---|---|
| Alex Morgan | alex@example.test | Secure Web Workshop, 2026-11-01T10:00:00Z |
| Jordan Lee | jordan@example.test | Secure Web Workshop, 2026-11-02T11:00:00Z |
| Casey Rivera | casey@example.test | Intro to Cryptography, 2026-11-03T12:00:00Z; Fall CTF Kickoff (cancelled) |
| Taylor Chen | taylor@example.test | none |

All data is fictional. All email addresses use `example.test`.

## Run the secure system (success case)

```bash
python3 app.py
```

Open http://127.0.0.1:5000, sign in as `alex@example.test`, then open
**Download my data** and click the download link. You receive a JSON file
with exactly the schema above: Alex's profile and only Alex's registration
for the Secure Web Workshop. No internal fields appear, and Jordan's
registration does not appear even though they share the event.

## Run the broken modes (attack / misuse case)

The broken modes run only from the local command line. There is no web route
for them, and no mode flag the browser can set.

```bash
python3 broken.py secure alex@example.test
python3 broken.py broken_full_fields alex@example.test
python3 broken.py broken_shared_event alex@example.test
python3 broken.py broken_all alex@example.test
```

Add `--db path/to/club.db` to use a different database, and `--out file.json`
to save the output.

### What each broken mode shows

**`broken_full_fields` — M1 removed.** Alex's own rows only, but the file
now carries his secret internal fields. Expected leak: `admin_notes`
(`SENTINEL-ALEX-ADMIN-NOTE-7Q2`), `account_flags`, `analytics_id`
(`SENTINEL-ALEX-ANALYTICS-9X4`), `password_hash`, and the registration
`internal_note` (`SENTINEL-ALEX-REG-NOTE-8R5`). No foreign rows: Jordan's
`2026-11-02T11:00:00Z` registration is absent. The rows are right and the
fields are wrong.

**`broken_shared_event` — M2 removed.** Only approved keys appear, so the
file looks clean. But it contains two registrations for the Secure Web
Workshop: Alex's `2026-11-01T10:00:00Z` and Jordan's
`2026-11-02T11:00:00Z`. The November 2 signup is Jordan's private record.
The fields are right and the rows are wrong. This is the harder leak to
notice, because the file looks clean until the timestamps are checked.

**`broken_all` — both removed.** Alex's secret internal fields appear AND
Jordan's registration appears, including Jordan's internal note
(`SENTINEL-JORDAN-REG-NOTE-2W9`). Both disclosure classes at once.

Try the other accounts too, including Taylor Chen (no registrations, empty
array) and Jordan Lee.

## Run the tests

```bash
python3 test_app.py
```

The suite uses `unittest` (no pytest needed) and seeds a fresh temporary
database for every test. It covers TC-01 (login/logout/session), TC-02
(profile and registration scoping), TC-03 (registration lifecycle), TC-05
(exact export schema), TC-06 (shared-event ownership for every account),
TC-07 (isolated field failure), TC-08 (isolated ownership failure), TC-09
(combined failure), TC-10 (schema growth: new internal columns stay out),
TC-11 (identity and mode tampering), TC-12 (empty and historical data),
TC-13 (database failure returns a safe error; failed writes roll back),
TC-14 (CSRF, unknown fields, wrong methods, escaping, no-store headers),
TC-16 (fresh setup and CLI reproducibility), and TC-17 (workshop catalogue).

## Project layout

| File | What it is |
|---|---|
| `app.py` | Flask app: login, profile, workshops, register/cancel, secure export endpoint |
| `exporter.py` | Export engine: M1 allowlist, M2 ownership predicate, broken modes, schema validator |
| `seed.py` | Creates and seeds the SQLite database with fictional fixtures |
| `broken.py` | Local CLI to run the secure and broken export modes |
| `test_app.py` | Automated test suite (unittest) |
| `requirements.txt` | Pinned dependencies (Flask) |
| `README.md` | This file |
| `.gitignore` | Excludes the database, `__pycache__`, venv, and evidence |

The generated `club.db` is not part of the deliverable. `seed.py` recreates it.

## Limitations and deferrals

Recorded from the specification; none of them weakens the export security
claim.

- **TC-04 capacity and concurrency** — deferred. Registration enforces
  capacity with a single count check, but two members racing for the last
  place have not been tested concurrently.
- **TC-15 usability and timing** — deferred. Keyboard/zoom/browser checks and
  the warm-export performance measurement were not run.
- **Performance target** — deferred. No performance target was measured.
- **16 KiB request-body limit** — deferred. Oversized request bodies are not
  rejected with 413 yet.
- **TC-18 course handoff review** — manual checklist (report formats,
  repository link, presentation timing, AI appendix), not an automated test.
- The export does not cover a stolen password, a replayed session, or a
  compromised server. A previously copied signed session cookie is not
  revoked server-side on sign-out.
- The demo runs over plain HTTP on 127.0.0.1 only. Do not deploy it as-is.
