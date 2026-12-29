"""app.py - Flask backend for the Onyx dashboard.

Fixes the one thing that mattered most: login used to be entirely
client-side with plaintext passwords sitting in the page's own JS source
(viewable via view-source on ANY visitor). Auth now happens here, server
side, with hashed passwords and a real session cookie.

Run from the project root (so `dashboard`, `scanner` and `screening` all
import; `python dashboard\\app.py` can't find them):
    export MYSQL_PASSWORD=sensorpw
    python -m dashboard.app
"""

import os
import time
from collections import defaultdict, deque

from flask import Flask, jsonify, request, session, send_from_directory
from werkzeug.security import check_password_hash

import dashboard.db as db
import scanner.scan_runner as scan_runner

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(32))
# Browsers won't send the session cookie on cross-site POSTs, so another
# site can't make an admin's browser fire /api/scan (belt and braces with
# the X-Onyx-Action header check there).
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Server-side lockout: 5 failed attempts per 5 minutes, PER USERNAME - the
# UI already claimed this; now it's actually enforced, not just decorative.
_failed_logins = defaultdict(deque)
LOCKOUT_MAX = 5
LOCKOUT_WINDOW = 5 * 60


def _locked_out(username):
    now = time.time()
    q = _failed_logins[username]
    while q and now - q[0] > LOCKOUT_WINDOW:
        q.popleft()
    return len(q) >= LOCKOUT_MAX


def _record_failure(username):
    _failed_logins[username].append(time.time())


# ------------------------------------------------------------------- auth
@app.post("/api/login")
def login():
    data = request.get_json(force=True, silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))

    if _locked_out(username):
        return jsonify(error="Too many failed attempts. Try again later."), 429

    try:
        conn = db.connect()
        try:
            user = db.fetch_user(conn, username)
        finally:
            conn.close()
    except db.pymysql.MySQLError:
        app.logger.exception("could not look up user during login")
        return jsonify(error="Login service is temporarily unavailable."), 503

    if not user or not check_password_hash(user["password_hash"], password):
        _record_failure(username)
        return jsonify(error="Wrong username or password."), 401

    _failed_logins.pop(username, None)
    session.clear()
    session["username"] = username
    session["role"] = user["role"]
    return jsonify(username=username, role=user["role"])


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/me")
def me():
    if "username" not in session:
        return jsonify(authenticated=False), 401
    return jsonify(authenticated=True, username=session["username"], role=session["role"])


def require_login():
    return "username" in session


def require_admin():
    return session.get("role") == "admin"


# --------------------------------------------------------------- data API
@app.get("/api/alerts")
def api_alerts():
    if not require_login():
        return jsonify(error="login required"), 401
    conn = db.connect()
    try:
        return jsonify(db.fetch_alerts(conn))
    finally:
        conn.close()


@app.get("/api/sensors")
def api_sensors():
    if not require_login():
        return jsonify(error="login required"), 401
    conn = db.connect()
    try:
        latest = db.fetch_sensor_latest(conn)
        out = {}
        for kind, row in latest.items():
            out[kind] = {k: (v.isoformat() if hasattr(v, "isoformat") else v)
                         for k, v in row.items()}
        return jsonify(out)
    finally:
        conn.close()


@app.get("/api/sensors/<kind>/series")
def api_sensor_series(kind):
    if not require_login():
        return jsonify(error="login required"), 401
    if kind not in ("water", "pir", "temp"):
        return jsonify(error="unknown sensor kind"), 404
    minutes = int(request.args.get("minutes", 60))
    conn = db.connect()
    try:
        rows = db.fetch_sensor_series(conn, kind, minutes=minutes)
        out = [{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in r.items()}
               for r in rows]
        return jsonify(out)
    finally:
        conn.close()


@app.get("/api/risk")
def api_risk():
    if not require_login():
        return jsonify(error="login required"), 401
    conn = db.connect()
    try:
        return jsonify(db.fetch_risk(conn))
    finally:
        conn.close()


@app.get("/api/audit")
def api_audit():
    if not require_login():
        return jsonify(error="login required"), 401
    if not require_admin():
        return jsonify(error="admin only"), 403
    conn = db.connect()
    try:
        return jsonify(db.fetch_audit(conn))
    finally:
        conn.close()


# ---------------------------------------------------------------- scanner
# Admin-only "Run scanner" button. The request carries no target: what gets
# scanned is fixed in scan_runner.SCAN_TARGETS. The request body is ignored.
def _log_scan_attempt(username, status, triggered_at):
    conn = db.connect()
    try:
        return db.insert_scan_log(conn, username, triggered_at,
                                  scan_runner.targets_label(), status)
    finally:
        conn.close()


def _log_scan_finish(scan_id, status, summary, error):
    conn = db.connect()
    try:
        db.finish_scan_log(conn, scan_id, status, summary, error)
    finally:
        conn.close()


@app.post("/api/scan")
def api_scan_start():
    if not require_login():
        return jsonify(error="login required"), 401
    username = session["username"]
    if not require_admin():
        try:  # a non-admin trying the endpoint is worth a log row too
            _log_scan_attempt(username, "forbidden", scan_runner._utc_now())
        except db.pymysql.MySQLError:
            app.logger.exception("could not log forbidden scan attempt")
        return jsonify(error="admin only"), 403
    # Another website can make a logged-in admin's browser POST here with a
    # plain form, but it can't add a custom header without a CORS preflight,
    # which this app never approves. So the header proves the click came
    # from our own page.
    if request.headers.get("X-Onyx-Action") != "run-scan":
        return jsonify(error="missing X-Onyx-Action header"), 400
    try:
        code, payload = scan_runner.start_scan(username, lambda status, when:
                                               _log_scan_attempt(username, status, when),
                                               _log_scan_finish)
    except db.pymysql.MySQLError:
        app.logger.exception("could not write scan_log; scan not started")
        return jsonify(error="Could not record the scan in scan_log, so it was not started."), 503
    resp = jsonify(payload)
    if code == 429:
        resp.headers["Retry-After"] = str(payload.get("retry_after", scan_runner.TRIGGER_WINDOW_SECONDS))
    return resp, code


@app.get("/api/scan-status")
def api_scan_status():
    if not require_login():
        return jsonify(error="login required"), 401
    if not require_admin():
        return jsonify(error="admin only"), 403
    snap = scan_runner.status()
    if snap["state"] == "idle":
        # Nothing run since this process started: show the last logged run.
        try:
            conn = db.connect()
            try:
                last = db.fetch_last_scan(conn)
            finally:
                conn.close()
        except db.pymysql.MySQLError:
            app.logger.exception("could not read scan_log")
            last = None
        if last and last["status"] == "running":
            last["status"] = "interrupted"  # the app restarted mid-scan
        snap["last_logged"] = last
    return jsonify(snap)


# ------------------------------------------------------------- static page
@app.get("/")
def index():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), "fixed_ONYX.html")


if __name__ == "__main__":
    app.run(debug=True, port=5000)