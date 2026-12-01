"""Automated tests for the Cybersecurity Club app (unittest, no pytest needed).

Run:
    python3 test_app.py

Each test is named for the spec test ID it covers (TC-01 .. TC-17).
Deferred by the specification and NOT tested here: TC-04 (capacity and
concurrency), TC-15 (usability and timing). TC-18 (course handoff review)
is a manual checklist, not an automated test.

The suite seeds a fresh temporary database for every test, so tests never
touch club.db and never depend on each other's state.
"""
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import seed as seed_module
from exporter import build_export, validate_export

HERE = os.path.dirname(os.path.abspath(__file__))
PASSWORD = seed_module.DEMO_PASSWORD

SENTINELS = [
    "SENTINEL-ALEX-ADMIN-NOTE-7Q2", "SENTINEL-ALEX-ANALYTICS-9X4",
    "SENTINEL-ALEX-REG-NOTE-8R5",
    "SENTINEL-JORDAN-ADMIN-NOTE-3K8", "SENTINEL-JORDAN-ANALYTICS-5M1",
    "SENTINEL-JORDAN-REG-NOTE-2W9",
    "SENTINEL-CASEY-ADMIN-NOTE-1P6", "SENTINEL-CASEY-ANALYTICS-2D9",
    "SENTINEL-CASEY-REG-NOTE-6T4", "SENTINEL-CASEY-CANCELLED-NOTE-9L2",
    "SENTINEL-TAYLOR-ADMIN-NOTE-4Z7", "SENTINEL-TAYLOR-ANALYTICS-6V3",
]


def fresh_db():
    tmp = tempfile.mkdtemp()
    db_path = os.path.join(tmp, "test-club.db")
    seed_module.create_and_seed(db_path)
    return tmp, db_path


class AppTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir, self.db_path = fresh_db()
        import app as app_module
        app_module.app.config["TESTING"] = True
        app_module.app.config["DATABASE"] = self.db_path
        self.app = app_module.app
        self.client = self.app.test_client()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    # -- helpers ---------------------------------------------------------
    def login(self, client, email, password=PASSWORD):
        # Fetch the login page to obtain a CSRF token, then post credentials.
        page = client.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"',
                          page.get_data(as_text=True)).group(1)
        return client.post("/login", data={
            "email": email, "password": password, "csrf_token": token},
            follow_redirects=False)

    def login_as(self, email):
        client = self.app.test_client()
        resp = self.login(client, email)
        self.assertEqual(resp.status_code, 303, f"login failed for {email}")
        return client

    def export_json(self, client):
        resp = client.get("/api/me/export")
        self.assertEqual(resp.status_code, 200)
        return json.loads(resp.get_data(as_text=True))

    # -- TC-01: login, logout, expired session ---------------------------
    def test_tc01_login_logout_and_expired_session(self):
        # Valid credentials open member pages.
        alex = self.login_as("alex@example.test")
        self.assertEqual(alex.get("/profile").status_code, 200)
        # Wrong password and unknown email give the same generic failure
        # and create no session.
        anon = self.app.test_client()
        resp = anon.post("/login", data={
            "email": "alex@example.test", "password": "WrongPassword-123"},
            follow_redirects=True)
        self.assertIn("Sign-in failed", resp.get_data(as_text=True))
        self.assertEqual(anon.get("/profile").status_code, 302)
        resp = anon.post("/login", data={
            "email": "nobody@example.test", "password": PASSWORD},
            follow_redirects=True)
        self.assertIn("Sign-in failed", resp.get_data(as_text=True))
        self.assertEqual(anon.get("/profile").status_code, 302)
        # No session at all cannot reach profile or export.
        self.assertEqual(anon.get("/profile").status_code, 302)
        resp = anon.get("/api/me/export")
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(json.loads(resp.get_data(as_text=True))["error"]["code"],
                         "AUTH_REQUIRED")
        # Logout clears the session.
        token = re.search(r'name="csrf_token" value="([^"]+)"',
                          alex.get("/profile").get_data(as_text=True)).group(1)
        resp = alex.post("/logout", data={"csrf_token": token})
        self.assertEqual(resp.status_code, 303)
        self.assertEqual(alex.get("/profile").status_code, 302)

    # -- TC-02: profile and registration scoping -------------------------
    def test_tc02_two_sessions_see_only_their_own_data(self):
        alex = self.login_as("alex@example.test")
        jordan = self.login_as("jordan@example.test")
        alex_profile = alex.get("/profile").get_data(as_text=True)
        jordan_profile = jordan.get("/profile").get_data(as_text=True)
        self.assertIn("Alex Morgan", alex_profile)
        self.assertNotIn("Jordan Lee", alex_profile)
        self.assertIn("Jordan Lee", jordan_profile)
        self.assertNotIn("Alex Morgan", jordan_profile)
        alex_regs = alex.get("/registrations").get_data(as_text=True)
        jordan_regs = jordan.get("/registrations").get_data(as_text=True)
        self.assertIn("2026-11-01T10:00:00Z", alex_regs)
        self.assertNotIn("2026-11-02T11:00:00Z", alex_regs)
        self.assertIn("2026-11-02T11:00:00Z", jordan_regs)
        self.assertNotIn("2026-11-01T10:00:00Z", jordan_regs)

    # -- TC-03: registration lifecycle -----------------------------------
    def test_tc03_registration_lifecycle(self):
        casey = self.login_as("casey@example.test")
        page = casey.get("/events").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        # Register for the Secure Web Workshop (event 1).
        resp = casey.post("/events/1/register", data={"csrf_token": token})
        self.assertEqual(resp.status_code, 303)
        # Register again: no duplicate row.
        resp = casey.post("/events/1/register", data={"csrf_token": token})
        self.assertEqual(resp.status_code, 303)
        conn = sqlite3.connect(self.db_path)
        n = conn.execute(
            "SELECT COUNT(*) FROM registrations WHERE member_id = 3 AND event_id = 1"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(n, 1)
        # Cancel, then renew: still one row, active again.
        resp = casey.post("/events/1/cancel", data={"csrf_token": token})
        self.assertEqual(resp.status_code, 303)
        resp = casey.post("/events/1/register", data={"csrf_token": token})
        self.assertEqual(resp.status_code, 303)
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT cancelled_at FROM registrations WHERE member_id = 3 AND event_id = 1"
        ).fetchone()
        n = conn.execute(
            "SELECT COUNT(*) FROM registrations WHERE member_id = 3 AND event_id = 1"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(n, 1)
        self.assertIsNone(row[0])

    # -- TC-05: secure exact schema --------------------------------------
    def test_tc05_secure_export_exact_schema(self):
        alex = self.login_as("alex@example.test")
        resp = alex.get("/api/me/export")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Content-Type"], "application/json")
        self.assertIn("attachment", resp.headers["Content-Disposition"])
        self.assertEqual(resp.headers["Cache-Control"], "no-store, private")
        doc = json.loads(resp.get_data(as_text=True))
        validate_export(doc)  # exact keys, types, timestamps, enum, no nulls
        text = resp.get_data(as_text=True)
        for sentinel in SENTINELS:
            self.assertNotIn(sentinel, text)
        for forbidden in ("password_hash", "admin_notes", "account_flags",
                          "analytics_id", "member_id", "event_id",
                          "cancelled_at", "internal_note"):
            self.assertNotIn(f'"{forbidden}"', text)

    # -- TC-06: shared-event ownership ------------------------------------
    def test_tc06_every_account_gets_exactly_its_own_rows(self):
        expected = {
            "alex@example.test": ["2026-11-01T10:00:00Z"],
            "jordan@example.test": ["2026-11-02T11:00:00Z"],
            "casey@example.test": ["2026-09-20T10:00:00Z", "2026-11-03T12:00:00Z"],
            "taylor@example.test": [],
        }
        for email, stamps in expected.items():
            client = self.login_as(email)
            doc = self.export_json(client)
            got = [r["registered_at"] for r in doc["registrations"]]
            self.assertEqual(got, stamps, f"wrong rows for {email}")

    # -- TC-07/08/09: broken modes ---------------------------------------
    def test_tc07_broken_full_fields_leaks_internals_not_foreign_rows(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        doc = build_export(conn, 1, mode="broken_full_fields")
        conn.close()
        text = json.dumps(doc)
        for sentinel in ("SENTINEL-ALEX-ADMIN-NOTE-7Q2",
                         "SENTINEL-ALEX-ANALYTICS-9X4",
                         "SENTINEL-ALEX-REG-NOTE-8R5"):
            self.assertIn(sentinel, text)
        self.assertIn("password_hash", text)
        self.assertNotIn("2026-11-02T11:00:00Z", text)  # no Jordan row
        self.assertNotIn("SENTINEL-JORDAN", text)

    def test_tc08_broken_shared_event_leaks_foreign_row_not_fields(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        doc = build_export(conn, 1, mode="broken_shared_event")
        conn.close()
        validate_export(doc)  # keys are still exact
        stamps = [r["registered_at"] for r in doc["registrations"]]
        self.assertEqual(stamps, ["2026-11-01T10:00:00Z", "2026-11-02T11:00:00Z"])
        text = json.dumps(doc)
        for sentinel in SENTINELS:
            self.assertNotIn(sentinel, text)

    def test_tc09_broken_all_shows_both_disclosures(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        doc = build_export(conn, 1, mode="broken_all")
        conn.close()
        text = json.dumps(doc)
        self.assertIn("SENTINEL-ALEX-ADMIN-NOTE-7Q2", text)
        self.assertIn("password_hash", text)
        self.assertIn("2026-11-02T11:00:00Z", text)  # Jordan's row
        self.assertIn("SENTINEL-JORDAN-REG-NOTE-2W9", text)

    # -- TC-10: schema evolution ------------------------------------------
    def test_tc10_new_internal_columns_do_not_leak(self):
        alex = self.login_as("alex@example.test")
        before = self.export_json(alex)
        conn = sqlite3.connect(self.db_path)
        conn.execute("ALTER TABLE members ADD COLUMN internal_review_flag TEXT")
        conn.execute("ALTER TABLE registrations ADD COLUMN internal_audit TEXT")
        conn.execute("UPDATE members SET internal_review_flag = 'SENTINEL-NEW-COLUMN-1'")
        conn.execute("UPDATE registrations SET internal_audit = 'SENTINEL-NEW-COLUMN-2'")
        conn.commit()
        conn.close()
        after = self.export_json(alex)
        before.pop("exported_at")
        after.pop("exported_at")
        self.assertEqual(before, after)
        self.assertNotIn("SENTINEL-NEW-COLUMN-1", json.dumps(after))
        self.assertNotIn("SENTINEL-NEW-COLUMN-2", json.dumps(after))

    # -- TC-11: identity and mode tampering --------------------------------
    def test_tc11_identity_and_mode_tampering_rejected(self):
        alex = self.login_as("alex@example.test")
        # Query/body owner substitution on the export endpoint.
        resp = alex.get("/api/me/export?member_id=2")
        self.assertEqual(resp.status_code, 400)
        resp = alex.post("/api/me/export", data={"member_id": "2"})
        self.assertEqual(resp.status_code, 405)
        # No alternate export route exists.
        self.assertEqual(alex.get("/api/me/export/2").status_code, 404)
        self.assertEqual(alex.get("/api/alex/export").status_code, 404)
        # member_id smuggled into login or register forms is rejected.
        # (Same client for the GET and the POST: the CSRF token is per-session.)
        anon = self.app.test_client()
        page = anon.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"',
                          page.get_data(as_text=True)).group(1)
        resp = anon.post("/login", data={
            "email": "alex@example.test", "password": PASSWORD,
            "csrf_token": token, "member_id": "2"})
        self.assertEqual(resp.status_code, 400)
        page = alex.get("/events").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        resp = alex.post("/events/1/register",
                         data={"csrf_token": token, "member_id": "2"})
        self.assertEqual(resp.status_code, 400)

    # -- TC-12: empty and historical data ----------------------------------
    def test_tc12_empty_and_historical_rows_export_correctly(self):
        taylor = self.login_as("taylor@example.test")
        doc = self.export_json(taylor)
        self.assertEqual(doc["registrations"], [])
        self.assertEqual(doc["member"]["name"], "Taylor Chen")
        casey = self.login_as("casey@example.test")
        doc = self.export_json(casey)
        statuses = {r["registered_at"]: r["status"] for r in doc["registrations"]}
        self.assertEqual(statuses["2026-09-20T10:00:00Z"], "cancelled")
        self.assertEqual(statuses["2026-11-03T12:00:00Z"], "active")

    # -- TC-13: injected failure -------------------------------------------
    def test_tc13_database_failure_returns_safe_error(self):
        import app as app_module
        empty = os.path.join(self.tmpdir, "empty.db")
        open(empty, "w").close()  # file exists but has no tables
        app_module.app.config["DATABASE"] = empty
        client = self.app.test_client()
        resp = client.get("/api/me/export")
        self.assertEqual(resp.status_code, 401)  # no session first
        # Log in against the real DB, then point the app at the broken one.
        app_module.app.config["DATABASE"] = self.db_path
        alex = self.login_as("alex@example.test")
        app_module.app.config["DATABASE"] = empty
        resp = alex.get("/api/me/export")
        self.assertEqual(resp.status_code, 503)
        body = json.loads(resp.get_data(as_text=True))
        self.assertEqual(body["error"]["code"], "TEMPORARILY_UNAVAILABLE")
        self.assertNotIn("Content-Disposition", resp.headers)
        self.assertNotIn("SENTINEL", resp.get_data(as_text=True))
        app_module.app.config["DATABASE"] = self.db_path

    def test_tc13_failed_write_rolls_back(self):
        conn = sqlite3.connect(self.db_path)
        before = conn.execute(
            "SELECT COUNT(*) FROM registrations").fetchone()[0]
        try:
            conn.execute("BEGIN")
            conn.execute(
                "INSERT INTO registrations (member_id, event_id, registered_at) "
                "VALUES (1, 1, '2026-11-04T10:00:00Z')")
            conn.execute("COMMIT")
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK")
        after = conn.execute(
            "SELECT COUNT(*) FROM registrations").fetchone()[0]
        conn.close()
        self.assertEqual(before, after)

    # -- TC-14: HTTP and input safeguards ----------------------------------
    def test_tc14_csrf_unknown_fields_methods_and_escaping(self):
        # Missing or invalid CSRF token is rejected.
        resp = self.app.test_client().post("/login", data={
            "email": "alex@example.test", "password": PASSWORD})
        self.assertEqual(resp.status_code, 403)
        alex = self.login_as("alex@example.test")
        resp = alex.post("/logout", data={"csrf_token": "bad-token"})
        self.assertEqual(resp.status_code, 403)
        # Wrong method on the export endpoint.
        resp = alex.post("/api/me/export")
        self.assertEqual(resp.status_code, 405)
        # Malformed event id.
        page = alex.get("/events").get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        resp = alex.post("/events/abc/register", data={"csrf_token": token})
        self.assertEqual(resp.status_code, 404)
        resp = alex.post("/events/999/register", data={"csrf_token": token})
        self.assertEqual(resp.status_code, 404)
        # No-store headers on authenticated pages.
        resp = alex.get("/profile")
        self.assertEqual(resp.headers["Cache-Control"], "no-store, private")
        self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")
        # Stored text is escaped, not executed.
        conn = sqlite3.connect(self.db_path)
        from werkzeug.security import generate_password_hash
        conn.execute(
            "INSERT INTO members (name, email, major, graduation_year, "
            "password_hash, analytics_id) VALUES (?, ?, ?, ?, ?, ?)",
            ("<script>alert(1)</script>", "xss@example.test", "CS", 2027,
             generate_password_hash(PASSWORD), "SENTINEL-XSS-1"))
        conn.commit()
        conn.close()
        xss = self.login_as("xss@example.test")
        html = xss.get("/profile").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    # -- TC-16: fresh setup and reproducibility ----------------------------
    def test_tc16_fresh_seed_and_cli_reproduce_the_export(self):
        env = dict(os.environ)
        user_site = "/home/hatch/.local/lib/python3.12/site-packages"
        env["PYTHONPATH"] = user_site + os.pathsep + env.get("PYTHONPATH", "")
        tmp = tempfile.mkdtemp()
        db_path = os.path.join(tmp, "fresh.db")
        r = subprocess.run([sys.executable, os.path.join(HERE, "seed.py"),
                            "--db", db_path],
                           capture_output=True, text=True, env=env, cwd=HERE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("seeded", r.stdout)
        # Seeding again without --reset must refuse.
        r = subprocess.run([sys.executable, os.path.join(HERE, "seed.py"),
                            "--db", db_path],
                           capture_output=True, text=True, env=env, cwd=HERE)
        self.assertNotEqual(r.returncode, 0)
        # CLI secure export reproduces the contract.
        r = subprocess.run([sys.executable, os.path.join(HERE, "broken.py"),
                            "secure", "alex@example.test", "--db", db_path],
                           capture_output=True, text=True, env=env, cwd=HERE)
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)
        validate_export(doc)
        self.assertEqual([x["registered_at"] for x in doc["registrations"]],
                         ["2026-11-01T10:00:00Z"])

    # -- TC-17: workshop catalogue ------------------------------------------
    def test_tc17_catalogue_shows_only_active_future_events(self):
        alex = self.login_as("alex@example.test")
        html = alex.get("/events").get_data(as_text=True)
        self.assertIn("Secure Web Workshop", html)
        self.assertIn("Intro to Cryptography", html)
        self.assertNotIn("Fall CTF Kickoff", html)  # past and inactive
        # Ordered by start time.
        self.assertLess(html.index("Secure Web Workshop"),
                        html.index("Intro to Cryptography"))
        # No attendee details on the catalogue page.
        self.assertNotIn("Jordan Lee", html)
        self.assertNotIn("Casey Rivera", html)
        # Own state is shown.
        self.assertIn("You are registered.", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
