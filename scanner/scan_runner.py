"""scan_runner.py - server side of the dashboard's admin-only "Run scanner" button.

What it does, in order, in a background thread:
  1. auth_check: port scan of each hardcoded target, flag ports not on its
     allowlist, then run the auth checks on every service it can test.
  2. dos_check: a short, mild load test on the target's expected port.
  3. risk_aggregation.score_hosts: combine BOTH sets of findings per device,
     so combo rules that need a load-test finding can actually fire.
  4. risk_writer.write_scores: the one existing device_risk upsert path.

Safety rules, enforced here and not in the page:
  * Targets come only from SCAN_TARGETS below. Nothing in a request, a config
    file or an environment variable can add or change a target. Changing what
    gets scanned means editing this file and restarting the app.
  * Every target must be a literal loopback/private IP (checked at import, no
    DNS lookup), on top of auth_check.require_private() at scan time.
  * One scan at a time, and at most one start per TRIGGER_WINDOW_SECONDS
    across all admins, using screening.py's sliding-window RateLimiter.

The rate limiter and the "running" flag live in this process's memory. That's
right for `python -m dashboard.app` (one process). Under gunicorn with several
workers each worker would get its own copy - run one worker for this app.
"""

import ipaddress
import logging
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from pipeline.screening import RateLimiter
from scanner import auth_check, dos_check, risk_writer
from scanner.risk_aggregation import score_hosts

import dashboard.db as db

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScanTarget:
    node_id: str               # row key in device_risk
    host: str                  # literal IP only
    scan_ports: tuple          # ports the port scan checks
    allowed_ports: frozenset   # ports this target is SUPPOSED to expose
    flood_port: int = None     # dos_check target port (skipped if not open)
    flood_service: str = None  # a dos_check.TIMERS key


# ---------------------------------------------------------------------------
# The complete list of things the button can ever scan.
#
# The sensor nodes (ESP32s) are not here on purpose: they only connect out to
# publish and run no listening service. The one network target is our own
# Mosquitto broker, reached over loopback because Flask and Mosquitto run on
# the same laptop.
#
# scan_ports is the broker's ports, not auth_check.COMMON_PORTS: 127.0.0.1 is
# the whole laptop, so a full common-port sweep would blame any other dev
# server (8080, 8000, 8888, ...) on "broker". 1883 = plain MQTT (should be
# closed), 8883 = MQTT over TLS (expected), 9001 = Mosquitto's usual
# websockets port (should be closed unless you use it).
# ---------------------------------------------------------------------------
SCAN_TARGETS = (
    ScanTarget(
        node_id="broker",
        host="127.0.0.1",
        scan_ports=(1883, 8883, 9001),
        allowed_ports=frozenset({8883}),
        flood_port=8883,
        flood_service="mqtt-tls",  # 8883 is a TLS listener; see dos_check
    ),
)

FLOOD_DURATION = 5.0   # seconds - dos_check's own mild defaults
FLOOD_RATE = 10.0      # requests per second
TRIGGER_WINDOW_SECONDS = 60

# max 1 start per window. One shared key, so two admins can't get two scans.
_trigger_limiter = RateLimiter(max_messages=1, window_seconds=TRIGGER_WINDOW_SECONDS)
_RATE_KEY = "scan-trigger"

# Pass/fail: any finding at or above this severity fails the device. LOW is
# informational (e.g. "No significant degradation observed").
FAIL_SEVERITIES = {"MEDIUM", "HIGH", "CRITICAL"}


def _validate_targets(targets):
    seen = set()
    for t in targets:
        ip = ipaddress.ip_address(t.host)  # ValueError on hostnames: IPs only
        if not (ip.is_loopback or ip.is_private):
            raise ValueError(f"scan target {t.host} is not loopback/private")
        if t.flood_service is not None and t.flood_service not in dos_check.TIMERS:
            raise ValueError(f"no dos_check timer for {t.flood_service!r}")
        if t.node_id in seen:
            raise ValueError(f"duplicate node_id {t.node_id!r}")
        seen.add(t.node_id)


_validate_targets(SCAN_TARGETS)  # a bad edit stops the app from starting


def targets_label(targets=SCAN_TARGETS):
    """What gets written to scan_log.targets, e.g. 'broker@127.0.0.1:1883,8883,9001'."""
    return "; ".join(f"{t.node_id}@{t.host}:{','.join(map(str, t.scan_ports))}"
                     for t in targets)[:255]


# ------------------------------------------------------------------- state
_start_lock = threading.Lock()   # serialises start attempts
_state_lock = threading.Lock()   # guards _state
_state = {"state": "idle"}       # idle | running | done | failed
_last_start = None               # monotonic time of the last accepted start


def _utc_now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.isoformat().replace("+00:00", "Z") if dt else None


def _update(**fields):
    with _state_lock:
        _state.update(fields)


def cooldown_remaining():
    if _last_start is None:
        return 0
    return max(0, int(round(TRIGGER_WINDOW_SECONDS - (time.monotonic() - _last_start))))


def status():
    """Snapshot for /api/scan-status. Safe to call at any time."""
    with _state_lock:
        snap = dict(_state)
    snap["targets"] = [{"node_id": t.node_id, "host": t.host} for t in SCAN_TARGETS]
    snap["cooldown_seconds"] = cooldown_remaining()
    snap["rate_limit_seconds"] = TRIGGER_WINDOW_SECONDS
    return snap


def start_scan(username, log_attempt, log_finish):
    """Try to start a scan for `username` (already checked to be an admin).

    log_attempt(status, triggered_at) -> scan_log id; must raise if it can't write.
    log_finish(scan_id, status, summary, error) is called from the worker thread.
    Returns (http_status, payload).
    """
    global _last_start
    with _start_lock:
        now = _utc_now()
        with _state_lock:
            running = _state.get("state") == "running"
        if running:
            _safe_log(log_attempt, "busy", now)
            return 409, {"error": "A scan is already running.", **status()}

        if not _trigger_limiter.allow(_RATE_KEY):
            _safe_log(log_attempt, "rate_limited", now)
            wait = cooldown_remaining()
            return 429, {"error": f"Scanner was run recently. Try again in {wait}s.",
                         "retry_after": wait, **status()}
        _last_start = time.monotonic()

        # No scan without its log row: if scan_log can't be written, refuse.
        # (The rate-limit slot stays used; with the database down nothing
        # useful could be saved anyway.)
        scan_id = log_attempt("running", now)

        _update(state="running", scan_id=scan_id, triggered_by=username,
                started_at=_iso(now), finished_at=None, step="Starting",
                results=[], error=None)
        threading.Thread(target=_worker, args=(scan_id, log_finish),
                         name=f"scan-{scan_id}", daemon=True).start()
    return 202, {"message": "Scan started.", **status()}


def _safe_log(log_attempt, status_name, when):
    try:
        log_attempt(status_name, when)
    except Exception:  # a refused attempt still gets refused if logging fails
        log.exception("could not write scan_log row for a %s attempt", status_name)


# ------------------------------------------------------------------ worker
def _worker(scan_id, log_finish):
    try:
        results = run_pipeline(progress=lambda text: _update(step=text))
        summary = "; ".join(_summary_part(r) for r in results)[:255]
        _update(state="done", finished_at=_iso(_utc_now()), step="Finished", results=results)
        final = ("done", summary, None)
    except Exception as err:
        log.exception("scan %s failed", scan_id)
        message = f"{type(err).__name__}: {err}"[:255]
        _update(state="failed", finished_at=_iso(_utc_now()), step="Failed", error=message)
        final = ("failed", None, message)
    try:
        log_finish(scan_id, *final)
    except Exception:
        log.exception("could not update scan_log row %s", scan_id)


def _summary_part(r):
    if r["verdict"] == "error":
        return f"{r['node_id']}=NOT SCANNED"
    return f"{r['node_id']}={r['severity']}({r['points']:g} pts,{r['verdict'].upper()})"


def _risk_writer_cfg():
    # The same env-driven defaults risk_writer uses from the command line.
    return risk_writer.cfg_from_env(risk_writer.build_arg_parser().parse_args([]))


def run_pipeline(progress=lambda text: None, targets=SCAN_TARGETS):
    """Scan, load-test, score, save. Returns one result dict per target."""
    node_map = {t.host: t.node_id for t in targets}
    per_node = {}
    scanned_hosts, all_findings = [], []

    for t in targets:
        entry = {"node_id": t.node_id, "host": t.host, "open_ports": [],
                 "notes": [], "findings": []}
        per_node[t.node_id] = entry

        progress(f"Port scan and auth checks: {t.node_id}")
        allowlist = {t.host: set(t.allowed_ports)}
        try:
            # = auth_check.scan_hosts(), unrolled so we keep the open-port list.
            services, findings = auth_check.scan_host(t.host, allowlist, list(t.scan_ports))
        except (OSError, ValueError) as err:
            entry["notes"].append(f"Could not scan: {err}")
            continue
        scanned_hosts.append(t.host)
        entry["open_ports"] = [port for _, port, _ in services]
        findings.extend(auth_check.run_checks(
            [(h, p, s) for h, p, s in services if s in auth_check.CHECKS]))

        if t.flood_port is not None:
            if t.flood_port in entry["open_ports"]:
                progress(f"Load test: {t.node_id} port {t.flood_port} "
                         f"({FLOOD_DURATION:g}s at {FLOOD_RATE:g}/s)")
                findings.extend(dos_check.flood_check(
                    t.host, t.flood_port, t.flood_service,
                    duration=FLOOD_DURATION, rate=FLOOD_RATE))
            else:
                entry["notes"].append(
                    f"Expected port {t.flood_port} is not open, so the load test was skipped.")
        all_findings.extend(findings)

    if not scanned_hosts:
        raise RuntimeError("no target could be scanned; nothing written to device_risk")

    all_findings = auth_check.deduplicate_findings(all_findings)
    all_findings.sort(key=lambda f: auth_check.SEVERITY_ORDER[f.severity])

    progress("Scoring")
    scores = score_hosts(scanned_hosts, all_findings, node_map)

    progress("Saving to device_risk")
    risk_writer.write_scores(_risk_writer_cfg(), scores)

    for f in all_findings:
        per_node[node_map[f.host]]["findings"].append(asdict(f))

    results = []
    for t in targets:
        entry = per_node[t.node_id]
        score = scores.get(t.node_id)
        if score is None:  # couldn't be scanned: its old device_risk row is left alone
            entry.update(verdict="error", severity=None, points=None, score=None,
                         band=None, explanation=[])
        else:
            ui_score, band = db.normalize_score(score.score, score.severity)
            failed = any(f["severity"] in FAIL_SEVERITIES for f in entry["findings"])
            entry.update(verdict="fail" if failed else "pass", severity=score.severity,
                         points=score.score, score=ui_score, band=band,
                         explanation=score.explanation)
        results.append(entry)
    return results
