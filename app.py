"""Cybersecurity Club membership app (Flask + SQLite, server-rendered HTML).

Routes:
    GET  /                        -> redirect to /profile or /login
    GET  /login  POST /login      -> seeded member sign-in (CSRF protected)
    POST /logout                  -> clear session (CSRF protected)
    GET  /profile                 -> own approved profile only
    GET  /events                  -> active future workshops
    GET  /registrations           -> own registration list
    POST /events/<id>/register    -> register / renew own registration
    POST /events/<id>/cancel      -> cancel own registration
    GET  /export                  -> export explanation page
    GET  /api/me/export           -> secure JSON download (M1 + M2, always)

Identity always comes from the server session. No route accepts a member_id
or a mode flag from the browser. The export endpoint accepts no query
parameters and no request body.

Run:
    python3 seed.py
    python3 app.py
Then open http://127.0.0.1:5000 and sign in as alex@example.test
(password: ClubDemo-2026!).

Configuration (environment variables):
    CLUB_DB          path to the SQLite database (default: club.db next to app.py)
    CLUB_SECRET_KEY  Flask secret key (default: dev-only value, change in production)
    PORT             port to listen on (default: 5000)
"""
import os
import secrets
import sqlite3
import uuid
from datetime import timedelta
from html import escape as htmlescape

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash

from exporter import build_export, get_member_by_id

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("CLUB_SECRET_KEY", "dev-only-change-me")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Loopback-only HTTP development profile: Secure is not set here because the
# demo runs over plain HTTP on 127.0.0.1. Never deploy like this.

DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "club.db")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config.get("DATABASE", DEFAULT_DB))
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# ---------------------------------------------------------------- helpers

def current_member():
    """Resolve the signed-in member from the server session only."""
    member_id = session.get("member_id")
    if member_id is None:
        return None
    return get_member_by_id(get_db(), member_id)


def require_login():
    member = current_member()
    if member is None:
        session.clear()
        return None
    return member


def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]


def check_csrf():
    """Validate the CSRF token on a POST form. Returns an error tuple or None."""
    token = request.form.get("csrf_token", "")
    if not token or token != session.get("_csrf_token"):
        abort(403, "Invalid CSRF token.")


def check_unknown_fields(allowed):
    """Reject form fields outside the allowed set with 400."""
    extra = set(request.form.keys()) - set(allowed)
    if extra:
        abort(400, f"Unknown form fields: {', '.join(sorted(extra))}.")


def error_envelope(code, message):
    return jsonify({"error": {"code": code, "message": message,
                              "request_id": uuid.uuid4().hex}})


def page(title, body_html, member=None):
    nav = ""
    if member:
        nav = (f'<nav><a href="/profile">Profile</a>'
               f'<a href="/events">Workshops</a>'
               f'<a href="/registrations">My registrations</a>'
               f'<a href="/export">Download my data</a>'
               f'<form method="post" action="/logout" style="display:inline">'
               f'<input type="hidden" name="csrf_token" value="{csrf_token()}">'
               f'<button type="submit">Sign out</button></form></nav>')
    return render_template_string(
        "<!doctype html><html><head><title>{{ title }}</title>"
        '<meta name="viewport" content="width=device-width, initial-scale=1"><style>'
        "body{font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;"
        "background:#0f172a;color:#e2e8f0;margin:0;line-height:1.5}"
        "header{background:#1e293b;padding:16px 24px;border-bottom:3px solid #38bdf8}"
        "header h1{margin:0;font-size:1.4rem;color:#f8fafc}"
        "nav{padding:12px 24px;background:#1e293b}"
        "nav a{color:#38bdf8;text-decoration:none;margin-right:16px}"
        "nav a:hover{text-decoration:underline}"
        "main{max-width:720px;margin:24px auto;padding:0 20px}"
        "h2{color:#f8fafc}"
        "a{color:#38bdf8}"
        "button,.btn{background:#0284c7;color:#fff;border:0;border-radius:6px;"
        "padding:8px 14px;cursor:pointer;font-size:1rem;text-decoration:none;"
        "display:inline-block}"
        "button:hover,.btn:hover{background:#0369a1}"
        "ul.flash{background:#14532d;border:1px solid #22c55e;border-radius:6px;"
        "padding:10px 16px;list-style:none}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;"
        "padding:18px 20px;margin:16px 0}"
        "</style></head><body>"
        "<header><h1>Cybersecurity Club</h1></header>{{ nav|safe }}<main>"
        "{% with msgs = get_flashed_messages() %}{% if msgs %}<ul class=\"flash\">"
        "{% for m in msgs %}<li>{{ m }}</li>{% endfor %}</ul>{% endif %}{% endwith %}"
        "<h2>{{ title }}</h2>{{ body|safe }}</main></body></html>",
        title=title, nav=nav, body=body_html)


@app.after_request
def no_store(response):
    # Authenticated pages and export errors must not be cached.
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# ---------------------------------------------------------------- routes

@app.route("/")
def index():
    if current_member():
        return redirect(url_for("profile"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if current_member():
            return redirect(url_for("profile"))
        return page("Sign in", f"""
            <form method="post">
              <input type="hidden" name="csrf_token" value="{csrf_token()}">
              <p>Email: <input type="email" name="email" required></p>
              <p>Password: <input type="password" name="password" required></p>
              <p><button type="submit">Sign in</button></p>
            </form>
            <p>Demo accounts: alex@example.test, jordan@example.test,
            casey@example.test, taylor@example.test &mdash; password
            <code>ClubDemo-2026!</code> for all of them.</p>""")
    # POST: authentication first, CSRF second, shape third.
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    db = get_db()
    row = db.execute(
        "SELECT id, password_hash FROM members WHERE lower(email) = lower(?)",
        (email,)).fetchone()
    if row is None or not check_password_hash(row["password_hash"], password):
        flash("Sign-in failed. Check your email and password and try again.")
        return redirect(url_for("login"), code=303)
    check_csrf()
    check_unknown_fields({"email", "password", "csrf_token"})
    if not (1 <= len(email) <= 254) or "@" not in email or not (1 <= len(password) <= 128):
        abort(400, "Invalid sign-in input.")
    session.clear()
    session["member_id"] = row["id"]
    session.permanent = True
    csrf_token()
    return redirect(url_for("profile"), code=303)


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    check_unknown_fields({"csrf_token"})
    session.clear()
    return redirect(url_for("login"), code=303)


@app.route("/profile")
def profile():
    member = require_login()
    if member is None:
        return redirect(url_for("login"))
    return page("My profile", f"""
        <p><strong>Name:</strong> {htmlescape(member['name'])}</p>
        <p><strong>Email:</strong> {htmlescape(member['email'])}</p>
        <p><strong>Major:</strong> {htmlescape(member['major'])}</p>
        <p><strong>Graduation year:</strong> {member['graduation_year']}</p>""",
        member=member)


@app.route("/events")
def events():
    member = require_login()
    if member is None:
        return redirect(url_for("login"))
    db = get_db()
    rows = db.execute(
        "SELECT e.*, "
        "EXISTS (SELECT 1 FROM registrations r WHERE r.event_id = e.id "
        "        AND r.member_id = ? AND r.cancelled_at IS NULL) AS registered "
        "FROM events e WHERE e.is_active = 1 "
        "AND e.starts_at > datetime('now') ORDER BY e.starts_at ASC",
        (member["id"],)).fetchall()
    items = ""
    for ev in rows:
        if ev["registered"]:
            action = (f'<form method="post" action="/events/{ev["id"]}/cancel">'
                      f'<input type="hidden" name="csrf_token" value="{csrf_token()}">'
                      f'<button type="submit">Cancel registration</button></form>')
            state = "You are registered."
        else:
            action = (f'<form method="post" action="/events/{ev["id"]}/register">'
                      f'<input type="hidden" name="csrf_token" value="{csrf_token()}">'
                      f'<button type="submit">Register</button></form>')
            state = "Not registered."
        items += (f"<li><strong>{htmlescape(ev['title'])}</strong> &mdash; {ev['starts_at']} "
                  f"&mdash; {htmlescape(ev['location'])} &mdash; {state} {action}</li>")
    return page("Workshops", f"<ul>{items or '<li>No upcoming workshops.</li>'}</ul>",
                member=member)


@app.route("/registrations")
def registrations():
    member = require_login()
    if member is None:
        return redirect(url_for("login"))
    db = get_db()
    rows = db.execute(
        "SELECT e.title, e.starts_at, r.registered_at, "
        "CASE WHEN r.cancelled_at IS NULL THEN 'active' ELSE 'cancelled' END AS status "
        "FROM registrations r JOIN events e ON e.id = r.event_id "
        "WHERE r.member_id = ? ORDER BY r.registered_at ASC, r.id ASC",
        (member["id"],)).fetchall()
    items = "".join(
        f"<li>{htmlescape(r['title'])} &mdash; {r['starts_at']} &mdash; registered "
        f"{r['registered_at']} &mdash; {r['status']}</li>" for r in rows)
    return page("My registrations",
                f"<ul>{items or '<li>No registrations yet.</li>'}</ul>",
                member=member)


def _event_or_404(event_id):
    try:
        event_id = int(event_id)
    except (TypeError, ValueError):
        abort(404)
    if event_id <= 0:
        abort(404)
    row = get_db().execute("SELECT * FROM events WHERE id = ?",
                           (event_id,)).fetchone()
    if row is None:
        abort(404)
    return row


@app.route("/events/<event_id>/register", methods=["POST"])
def register(event_id):
    member = require_login()
    if member is None:
        abort(401)
    check_csrf()
    check_unknown_fields({"csrf_token"})
    event = _event_or_404(event_id)
    db = get_db()
    if not event["is_active"] or event["starts_at"] <= _now_iso():
        abort(409, "This workshop is not open for registration.")
    active = db.execute(
        "SELECT COUNT(*) AS n FROM registrations "
        "WHERE event_id = ? AND cancelled_at IS NULL AND member_id != ?",
        (event["id"], member["id"])).fetchone()["n"]
    if active >= event["capacity"]:
        abort(409, "This workshop is full.")
    now = _now_iso()
    with db:
        cur = db.execute(
            "INSERT INTO registrations (member_id, event_id, registered_at) "
            "VALUES (?, ?, ?) ON CONFLICT(member_id, event_id) DO UPDATE SET "
            "registered_at = excluded.registered_at, cancelled_at = NULL",
            (member["id"], event["id"], now))
    flash(f"Registered for {event['title']}.")
    return redirect(url_for("registrations"), code=303)


@app.route("/events/<event_id>/cancel", methods=["POST"])
def cancel(event_id):
    member = require_login()
    if member is None:
        abort(401)
    check_csrf()
    check_unknown_fields({"csrf_token"})
    event = _event_or_404(event_id)
    db = get_db()
    if event["starts_at"] <= _now_iso():
        abort(409, "This workshop has already started.")
    with db:
        cur = db.execute(
            "UPDATE registrations SET cancelled_at = ? "
            "WHERE member_id = ? AND event_id = ? AND cancelled_at IS NULL",
            (_now_iso(), member["id"], event["id"]))
        if cur.rowcount == 0:
            abort(404, "No active registration for this workshop.")
    flash(f"Cancelled registration for {event['title']}.")
    return redirect(url_for("registrations"), code=303)


@app.route("/export")
def export_page():
    member = require_login()
    if member is None:
        return redirect(url_for("login"))
    return page("Download my data", """
        <div class="card"><p>Your export contains only your own profile and your own
        registrations: name, email, major, graduation year, and for each registration
        the event title, event start, registration time, and status. Nothing else
        leaves the server.</p>
        <p><a class="btn" href="/api/me/export">Download my data (JSON)</a></p></div>""",
        member=member)


@app.route("/api/me/export", methods=["GET"])
def api_export():
    # Session first, then reject any query parameters or request body.
    try:
        member = current_member()
    except sqlite3.Error:
        resp = error_envelope("TEMPORARILY_UNAVAILABLE",
                              "The export is temporarily unavailable.")
        resp.status_code = 503
        return resp
    if member is None:
        session.clear()
        resp = error_envelope("AUTH_REQUIRED", "Sign in to export your data.")
        resp.status_code = 401
        return resp
    if request.args or request.get_data():
        resp = error_envelope("INVALID_REQUEST",
                              "The export endpoint takes no parameters or body.")
        resp.status_code = 400
        return resp
    try:
        doc = build_export(get_db(), member["id"], mode="secure")
    except LookupError:
        session.clear()
        resp = error_envelope("AUTH_REQUIRED", "Sign in to export your data.")
        resp.status_code = 401
        return resp
    except sqlite3.Error:
        resp = error_envelope("TEMPORARILY_UNAVAILABLE",
                              "The export is temporarily unavailable.")
        resp.status_code = 503
        return resp
    except ValueError:
        resp = error_envelope("EXPORT_FAILED", "The export could not be built.")
        resp.status_code = 500
        return resp
    filename = "club-data-" + doc["exported_at"].replace(":", "").replace("-", "") + ".json"
    resp = jsonify(doc)
    resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return resp


def _now_iso():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@app.errorhandler(400)
def bad_request(e):
    if request.path.startswith("/api/"):
        return error_envelope("INVALID_REQUEST", str(e)), 400
    return page("Bad request", f"<p>{e}</p>"), 400


@app.errorhandler(401)
def unauthorized(e):
    if request.path.startswith("/api/"):
        return error_envelope("AUTH_REQUIRED", "Sign in to continue."), 401
    return redirect(url_for("login"))


@app.errorhandler(403)
def forbidden(e):
    return page("Forbidden", f"<p>{e}</p>"), 403


@app.errorhandler(404)
def not_found(e):
    return page("Not found", "<p>That page does not exist.</p>"), 404


@app.errorhandler(405)
def method_not_allowed(e):
    if request.path.startswith("/api/"):
        return error_envelope("INVALID_REQUEST", "Method not allowed."), 405
    return page("Method not allowed", "<p>That method is not allowed here.</p>"), 405


@app.errorhandler(409)
def conflict(e):
    return page("Conflict", f"<p>{e}</p>"), 409


if __name__ == "__main__":
    app.config["DATABASE"] = os.environ.get("CLUB_DB", DEFAULT_DB)
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")))
