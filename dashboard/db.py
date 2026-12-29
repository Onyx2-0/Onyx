"""db.py - MySQL access + shape-mapping for the Onyx dashboard.

Kept separate from app.py so the mapping functions (pure Python, no
database) can be unit-tested without a live MySQL connection. Uses the
same pymysql connection pattern as mqtt_subscriber.py / risk_writer.py:
password only from MYSQL_PASSWORD, never hardcoded.
"""

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pymysql

# ----------------------------------------------------------------- connect
def cfg_from_env():
    return {
        "host": os.environ.get("MYSQL_HOST", "localhost"),
        "port": int(os.environ.get("MYSQL_PORT", "3306")),
        "user": os.environ.get("MYSQL_USER", "sensor"),
        "password": os.environ.get("MYSQL_PASSWORD", ""),
        "database": os.environ.get("MYSQL_DATABASE", "sensors"),
        "ssl_ca": os.environ.get("MYSQL_SSL_CA"),
    }


def connect(cfg=None):
    cfg = cfg or cfg_from_env()
    kw = dict(host=cfg["host"], port=cfg["port"], user=cfg["user"],
              password=cfg["password"], database=cfg["database"],
              charset="utf8mb4", autocommit=True, connect_timeout=10,
              cursorclass=pymysql.cursors.DictCursor)
    if cfg.get("ssl_ca"):
        kw["ssl"] = {"ca": cfg["ssl_ca"]}
    return pymysql.connect(**kw)


def schema_statements():
    sql = (Path(__file__).resolve().parent.parent / "schema.sql").read_text()
    body = "\n".join(line for line in sql.splitlines() if not line.lstrip().startswith("--"))
    return [statement.strip() for statement in body.split(";") if statement.strip()]


def init_schema(cfg=None):
    conn = connect(cfg)
    try:
        with conn.cursor() as cur:
            for statement in schema_statements():
                cur.execute(statement)
    finally:
        conn.close()


def fetch_user(conn, username):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT username, password_hash, role FROM users WHERE username = %s",
            (username,),
        )
        return cur.fetchone()


# ------------------------------------------------------------ sensor tags
SENSOR_TAG = {"water": "Water", "pir": "Motion", "temp": "DHT11"}
NODE_LABEL = {"node1": "Node 1 (Water Tank)", "node2": "Node 2 (Motion PIR)", "node3": "Node 3 (DHT11 Climate)"}


# ------------------------------------------------------- decision mapping
# audit_log.decision is the one real column. Both screens derive their own
# vocabulary from it, so a decision only ever needs mapping in ONE place.
def alert_status(decision):
    """Maps to the Alerts screen's 3-state vocabulary."""
    return {"accepted": "normal", "flagged": "flagged",
            "rejected": "rejected", "rate_limited": "rejected"}.get(decision, "flagged")


def audit_result(decision):
    """Maps to the Audit screen's 4-state vocabulary."""
    return {"accepted": "normal", "flagged": "warning",
            "rejected": "rejected", "rate_limited": "throttled"}.get(decision, "warning")


def audit_code(decision, sensor, reason):
    if decision == "rejected":
        return "REJECTED_IMPOSSIBLE_READING" if "outside" in reason else "REJECTED_READING"
    if decision == "flagged":
        return "FLAGGED_UNUSUAL_READING"
    if decision == "rate_limited":
        return "RATE_LIMIT_EXCEEDED (DoS)"
    return "READING_ACCEPTED"


# --------------------------------------------------- risk score normalizer
# Risk points are 0-60 and are not normalized onto a second scale.
MAX_RISK_POINTS = 60


def normalize_score(points, severity):
    """Return a capped 0-60 risk score and its calibrated UI band."""
    score = max(0, min(MAX_RISK_POINTS, int(round(float(points)))))
    if score >= 30:
        band = "Extreme"
    elif score >= 18:
        band = "High"
    elif score >= 8:
        band = "Medium"
    else:
        band = "Low"
    return score, band


# -------------------------------------------------------------- queries
def fetch_alerts(conn, limit=50):
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM audit_log ORDER BY ts DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
    out = []
    for r in rows:
        tag = SENSOR_TAG.get(r["sensor"], r["sensor"])
        out.append({
            "id": f"a{r['id']}",
            "time": r["ts"].strftime("%H:%M:%S"),
            "node": r["node_id"],
            "tag": tag,
            "status": alert_status(r["decision"]),
            "title": f"{r['decision'].replace('_', ' ').title()}: {r['reason']}"[:120],
            "desc": r["reason"],
            "rule": f"screening.py · {r['decision']}",
            "action": "Dropped, audit_log only" if r["decision"] in ("rejected", "rate_limited")
                      else "Stored in readings",
            "payload": {"node_id": r["node_id"], "sensor": r["sensor"], "ts": r["ts"].isoformat()},
        })
    return out


def fetch_audit(conn, limit=100):
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM audit_log ORDER BY ts DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
    out = []
    for r in rows:
        out.append({
            "key": f"evt-{r['id']}",
            "id": f"#EVT-{r['id']}",
            "time": r["ts"].strftime("%H:%M:%S"),
            "result": audit_result(r["decision"]),
            "title": r["decision"].replace("_", " ").title(),
            "sub": f"Source: {r['node_id']} · {r['reason']}"[:120],
            "code": audit_code(r["decision"], r["sensor"], r["reason"]),
            "origin": NODE_LABEL.get(r["node_id"], r["node_id"]),
            "rule": f"screening.py · {r['decision']} · {r['reason']}"[:160],
            "payload": {"node_id": r["node_id"], "sensor": r["sensor"], "ts": r["ts"].isoformat(),
                        "reason": r["reason"]},
            "action": "Dropped before MySQL insert" if r["decision"] in ("rejected", "rate_limited")
                      else "Stored in readings",
        })
    return out


def fetch_risk(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM device_risk")
        rows = cur.fetchall()
    out = []
    for r in rows:
        # Ignore legacy/simulator rows that are no longer part of the
        # dashboard or the fixed infrastructure scanner target list.
        if r["node_id"] not in ("node1", "node2", "node3", "broker"):
            continue
        score, band = normalize_score(r["score"], r["severity"])
        out.append({
            "node_id": r["node_id"],
            "score": score,
            "band": band,
            "raw_points": r["score"],
            "raw_severity": r["severity"],
            "last_scanned": r["last_scanned"].isoformat(),
        })
    return out


# --------------------------------------------------------------- scan_log
def insert_scan_log(conn, username, triggered_at, targets, status):
    """One row per press of "Run scanner", including refused presses."""
    finished = None if status == "running" else triggered_at
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO scan_log (triggered_by, triggered_at, targets, status, finished_at) "
            "VALUES (%s, %s, %s, %s, %s)",
            (username, triggered_at.replace(tzinfo=None), targets, status,
             finished.replace(tzinfo=None) if finished else None),
        )
        return cur.lastrowid


def finish_scan_log(conn, scan_id, status, summary, error):
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE scan_log SET status = %s, finished_at = %s, summary = %s, error = %s "
            "WHERE id = %s",
            (status, datetime.now(timezone.utc).replace(tzinfo=None), summary, error, scan_id),
        )


def fetch_last_scan(conn):
    """Most recent scan that actually ran (not a refused press), or None."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM scan_log WHERE status IN ('running', 'done', 'failed') "
            "ORDER BY triggered_at DESC LIMIT 1"
        )
        row = cur.fetchone()
    if not row:
        return None
    return {
        "scan_id": row["id"],
        "triggered_by": row["triggered_by"],
        "started_at": _utc_iso(row["triggered_at"]),
        "finished_at": _utc_iso(row["finished_at"]),
        "status": row["status"],
        "summary": row["summary"],
        "error": row["error"],
    }


def _utc_iso(dt):
    return dt.isoformat() + "Z" if dt else None


def fetch_sensor_latest(conn):
    """Latest reading per sensor kind, for the overview/sensor cards."""
    out = {}
    with conn.cursor() as cur:
        for kind in ("water", "pir", "temp"):
            cur.execute(
                "SELECT * FROM readings WHERE sensor = %s ORDER BY ts DESC LIMIT 1", (kind,)
            )
            row = cur.fetchone()
            if row:
                out[kind] = row
    return out


def fetch_sensor_series(conn, kind, minutes=60, points=48):
    """Downsampled time series for one sensor kind, for the chart."""
    since = datetime.utcnow() - timedelta(minutes=minutes)
    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM readings WHERE sensor = %s AND ts >= %s ORDER BY ts ASC", (kind, since)
        )
        rows = cur.fetchall()
    if len(rows) > points:
        step = len(rows) / points
        rows = [rows[int(i * step)] for i in range(points)]
    return rows