"""
SOC Lab — Dual-Service Local SIEM Dashboard, Syslog Collector & Vulnerable Practice Target.
Runs with Python 3 standard library only (zero external dependencies).
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import socketserver
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LOGS_DIR = BASE_DIR / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)
EVENTS_FILE = LOGS_DIR / "lab_events.jsonl"
ALERTS_FILE = LOGS_DIR / "soc_alerts.jsonl"

STATE_LOCK = threading.Lock()
RECENT_EVENTS: deque[dict] = deque(maxlen=250)
ALERTS: deque[dict] = deque(maxlen=200)
FAILED_LOGINS_BY_IP: dict[str, deque[float]] = defaultdict(deque)
NOT_FOUND_BY_IP: dict[str, deque[float]] = defaultdict(deque)

SQLI_PATTERN = re.compile(
    r"(\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|'--|\bsleep\s*\(|\bbenchmark\s*\(|information_schema)",
    re.IGNORECASE,
)
XSS_PATTERN = re.compile(
    r"(<script\b|javascript:|onerror\s*=|onload\s*=|<svg\b[^>]*on)",
    re.IGNORECASE,
)
LFI_PATTERN = re.compile(
    r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)",
    re.IGNORECASE,
)
CMDI_PATTERN = re.compile(
    r"(;\s*(id|whoami|uname|cat|ls)\b|\|\s*(id|whoami|cat|nc|bash)\b|&&\s*(id|whoami|cat)\b|\$\([^)]+\))",
    re.IGNORECASE,
)
SCANNER_UA_PATTERN = re.compile(
    r"(sqlmap|nikto|gobuster|dirb|dirbuster|ffuf|wfuzz|nuclei|nmap|hydra|masscan)",
    re.IGNORECASE,
)
SENSITIVE_PATHS = {"/admin", "/.env", "/wp-login.php", "/config", "/.git/config", "/phpmyadmin"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def append_jsonl(path: Path, record: dict) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def record_alert(
    rule_id: str,
    title: str,
    severity: str,
    mitre: str,
    src_ip: str,
    evidence: str,
) -> dict:
    alert = {
        "id": f"ALT-{int(time.time() * 1000) % 1000000:06d}-{len(ALERTS) + 1}",
        "timestamp": utc_now_iso(),
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "mitre": mitre,
        "src_ip": src_ip,
        "evidence": evidence[:280],
        "status": "OPEN",
    }
    ALERTS.appendleft(alert)
    append_jsonl(ALERTS_FILE, alert)
    return alert


def evaluate_event(event: dict) -> list[dict]:
    """Run deterministic SIEM detection rules against an incoming telemetry event."""
    triggered: list[dict] = []
    now = time.time()
    src_ip = event.get("src_ip", "unknown")
    path = event.get("path", "")
    raw_query = event.get("query", "")
    body = event.get("body", "")
    ua = event.get("user_agent", "")
    status = int(event.get("status", 200))
    combined = f"{path} {raw_query} {body}"

    if SCANNER_UA_PATTERN.search(ua):
        triggered.append(
            record_alert(
                "SOC-106",
                "Automated Recon / Scanner User-Agent Detected",
                "MEDIUM",
                "T1595 (Active Scanning)",
                src_ip,
                f"User-Agent={ua} on {path}",
            )
        )

    if SQLI_PATTERN.search(combined):
        triggered.append(
            record_alert(
                "SOC-102",
                "SQL Injection Attack Pattern",
                "CRITICAL",
                "T1190 (Exploit Public-Facing App)",
                src_ip,
                f"Payload on {path}: {combined[:160]}",
            )
        )

    if XSS_PATTERN.search(combined):
        triggered.append(
            record_alert(
                "SOC-103",
                "Cross-Site Scripting (XSS) Probe",
                "HIGH",
                "T1059.007 (JavaScript Execution)",
                src_ip,
                f"Payload on {path}: {combined[:160]}",
            )
        )

    if LFI_PATTERN.search(combined):
        triggered.append(
            record_alert(
                "SOC-104",
                "Path Traversal / Local File Inclusion Attempt",
                "HIGH",
                "T1083 (File & Directory Discovery)",
                src_ip,
                f"Path probe: {combined[:160]}",
            )
        )

    if CMDI_PATTERN.search(combined):
        triggered.append(
            record_alert(
                "SOC-105",
                "OS Command Injection Attempt",
                "CRITICAL",
                "T1059 (Command & Scripting Interpreter)",
                src_ip,
                f"Command payload: {combined[:160]}",
            )
        )

    clean_path = path.split("?")[0]
    if clean_path in SENSITIVE_PATHS:
        triggered.append(
            record_alert(
                "SOC-107",
                "Sensitive Admin / Config Endpoint Probed",
                "MEDIUM",
                "T1087 / T1190 (Endpoint Discovery)",
                src_ip,
                f"Requested sensitive path {clean_path} (HTTP {status})",
            )
        )

    if event.get("event_type") == "auth_failed":
        bucket = FAILED_LOGINS_BY_IP[src_ip]
        bucket.append(now)
        while bucket and now - bucket[0] > 60:
            bucket.popleft()
        if len(bucket) == 5:
            triggered.append(
                record_alert(
                    "SOC-101",
                    "Brute-Force Login Burst Detected (5+ failures / 60s)",
                    "HIGH",
                    "T1110 (Brute Force)",
                    src_ip,
                    f"5 failed auth attempts within 60s from {src_ip}",
                )
            )

    if status == 404:
        nf_bucket = NOT_FOUND_BY_IP[src_ip]
        nf_bucket.append(now)
        while nf_bucket and now - nf_bucket[0] > 30:
            nf_bucket.popleft()
        if len(nf_bucket) == 10:
            triggered.append(
                record_alert(
                    "SOC-106B",
                    "Directory Enumeration / 404 Flood Detected",
                    "MEDIUM",
                    "T1595.003 (Wordlist Scanning)",
                    src_ip,
                    f"10 HTTP 404 responses within 30s from {src_ip}",
                )
            )

    return triggered


def ingest_event(event: dict) -> dict:
    with STATE_LOCK:
        event.setdefault("timestamp", utc_now_iso())
        RECENT_EVENTS.appendleft(event)
        append_jsonl(EVENTS_FILE, event)
        alerts = evaluate_event(event)
    return {"event": event, "alerts_triggered": len(alerts)}


TARGET_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SOC Lab — Vulnerable Practice Target</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0b0708; color: #f8fafc; max-width: 780px; margin: 2rem auto; padding: 0 1rem; }
    .card { background: #160c0e; border: 1px solid rgba(245,158,11,0.35); border-radius: 10px; padding: 1.25rem; margin-bottom: 1rem; }
    h1, h2 { color: #fbbf24; margin-top: 0; }
    input, button { padding: 0.5rem 0.75rem; border-radius: 6px; border: 1px solid #475569; background: #090506; color: #fff; }
    button { background: #dc2626; border-color: #f59e0b; font-weight: 700; cursor: pointer; }
    code { color: #fbbf24; }
  </style>
</head>
<body>
  <div class="card">
    <h1>SOC Lab Practice Target (Port 8081)</h1>
    <p>Authorized local training target. Every request is logged and analyzed in real time by the SOC SIEM Dashboard (Port 8082).</p>
  </div>
  <div class="card">
    <h2>1. Auth Endpoint (<code>POST /login</code>)</h2>
    <form method="POST" action="/login">
      <input name="username" placeholder="username (e.g. admin)" required>
      <input name="password" type="password" placeholder="password" required>
      <button type="submit">Test Login</button>
    </form>
  </div>
  <div class="card">
    <h2>2. Search / SQLi / XSS Endpoint (<code>GET /search?q=</code>)</h2>
    <form method="GET" action="/search">
      <input name="q" placeholder="Search query or payload..." style="width: 70%;">
      <button type="submit">Search</button>
    </form>
  </div>
  <div class="card">
    <h2>3. File / Ping Endpoints</h2>
    <p><code>GET /file?path=notes.txt</code> &bull; <code>GET /api/ping?host=127.0.0.1</code> &bull; <code>GET /admin</code></p>
  </div>
</body>
</html>
"""


class TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _emit_and_send(self, status: int, body: str, content_type: str = "text/html", event_type: str = "http_request", raw_body: str = "") -> None:
        parsed = urllib.parse.urlsplit(self.path)
        src_ip = self.client_address[0]
        ua = self.headers.get("User-Agent", "-")
        ingest_event(
            {
                "source": "web-target",
                "event_type": event_type,
                "method": self.command,
                "path": parsed.path,
                "query": urllib.parse.unquote_plus(parsed.query),
                "body": urllib.parse.unquote_plus(raw_body),
                "status": status,
                "src_ip": src_ip,
                "user_agent": ua,
            }
        )
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            self._emit_and_send(200, TARGET_HTML)
        elif parsed.path == "/search":
            q = params.get("q", [""])[0]
            self._emit_and_send(200, f"<p>Search results for: {html.escape(q)}</p><a href='/'>Back</a>")
        elif parsed.path == "/file":
            fp = params.get("path", ["readme.txt"])[0]
            self._emit_and_send(200, f"<pre>Simulated file view: {html.escape(fp)}</pre>")
        elif parsed.path == "/api/ping":
            host = params.get("host", ["127.0.0.1"])[0]
            self._emit_and_send(200, json.dumps({"simulated_ping": host, "status": "ok"}), "application/json")
        elif parsed.path in SENSITIVE_PATHS:
            self._emit_and_send(403, "403 Forbidden — Restricted Administrative Endpoint")
        else:
            self._emit_and_send(404, "404 Not Found")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw_body = self.rfile.read(min(length, 8192)).decode("utf-8", errors="replace")
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/login":
            fields = urllib.parse.parse_qs(raw_body)
            user = fields.get("username", [""])[0]
            pw = fields.get("password", [""])[0]
            if user == "soc_analyst" and pw == "LabPass!2026":
                self._emit_and_send(200, "Login succeeded for soc_analyst", "text/plain", "auth_success", raw_body)
            else:
                self._emit_and_send(401, f"Authentication failed for user '{user}'", "text/plain", "auth_failed", raw_body)
        else:
            self._emit_and_send(404, "Not Found", "text/plain", "http_request", raw_body)


SIEM_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ALMERIC.SEC // SOC Lab SIEM Console</title>
  <style>
    :root { --bg:#060405; --card:#140b0d; --border:rgba(245,158,11,0.32); --gold:#fbbf24; --red:#ef4444; --text:#faf6f2; --muted:#b5a7a3; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
    header { display:flex; justify-content:space-between; align-items:center; padding:1rem 1.5rem; border-bottom:1px solid var(--border); background:#0c0607; }
    h1 { margin:0; font-size:1.15rem; color:var(--gold); font-family: monospace; letter-spacing:0.06em; }
    main { max-width:1200px; margin:1.5rem auto; padding:0 1rem; display:grid; gap:1.25rem; }
    .stats { display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:0.85rem; }
    .stat { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:0.9rem 1rem; }
    .stat span { font-size:0.75rem; color:var(--muted); font-family:monospace; text-transform:uppercase; }
    .stat strong { display:block; font-size:1.6rem; margin-top:0.2rem; color:var(--gold); }
    .panel { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:1rem; overflow-x:auto; }
    .panel-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:0.8rem; }
    .panel h2 { margin:0; font-size:1rem; color:var(--gold); font-family:monospace; }
    button { background:#dc2626; color:#fff; border:1px solid var(--gold); padding:0.4rem 0.8rem; border-radius:6px; cursor:pointer; font-weight:600; font-size:0.8rem; }
    button.ack { background:#1e293b; border-color:#64748b; }
    table { width:100%; border-collapse:collapse; font-size:0.85rem; }
    th, td { text-align:left; padding:0.55rem 0.6rem; border-bottom:1px solid rgba(255,255,255,0.07); vertical-align:top; }
    th { color:var(--muted); font-family:monospace; font-size:0.75rem; text-transform:uppercase; }
    .sev-CRITICAL { color:#fca5a5; font-weight:700; }
    .sev-HIGH { color:#fb923c; font-weight:700; }
    .sev-MEDIUM { color:#fde68a; font-weight:700; }
    code { font-family:monospace; color:#fde68a; word-break:break-all; }
  </style>
</head>
<body>
  <header>
    <h1>ALMERIC.SEC // SOC LAB SIEM &amp; ALERT CONSOLE</h1>
    <div style="display:flex;gap:0.5rem;">
      <button onclick="refreshData()">Refresh Now</button>
      <button class="ack" onclick="clearLogs()">Clear Session</button>
    </div>
  </header>
  <main>
    <section class="stats">
      <div class="stat"><span>Total Events</span><strong id="st-events">0</strong></div>
      <div class="stat"><span>Total Alerts</span><strong id="st-alerts">0</strong></div>
      <div class="stat"><span>Critical / High</span><strong id="st-high" style="color:var(--red)">0</strong></div>
      <div class="stat"><span>Open Triage</span><strong id="st-open">0</strong></div>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>LIVE SOC ALERTS (MITRE ATT&amp;CK MAPPED)</h2></div>
      <table>
        <thead><tr><th>Time</th><th>Rule</th><th>Severity</th><th>MITRE ATT&amp;CK</th><th>Source IP</th><th>Evidence</th><th>Status</th></tr></thead>
        <tbody id="alerts-body"></tbody>
      </table>
    </section>

    <section class="panel">
      <div class="panel-head"><h2>RECENT TELEMETRY EVENTS (WEB + SYSLOG)</h2></div>
      <table>
        <thead><tr><th>Time</th><th>Source</th><th>Type</th><th>Method / Path</th><th>Status</th><th>Source IP</th><th>User-Agent / Payload</th></tr></thead>
        <tbody id="events-body"></tbody>
      </table>
    </section>
  </main>
  <script>
    async function refreshData() {
      const res = await fetch('/api/dashboard');
      const data = await res.json();
      document.getElementById('st-events').textContent = data.stats.total_events;
      document.getElementById('st-alerts').textContent = data.stats.total_alerts;
      document.getElementById('st-high').textContent = data.stats.critical_high;
      document.getElementById('st-open').textContent = data.stats.open_alerts;

      const ab = document.getElementById('alerts-body');
      ab.innerHTML = data.alerts.map(a => `
        <tr>
          <td><code>${a.timestamp.slice(11,19)}</code></td>
          <td><code>${a.rule_id}</code><br>${a.title}</td>
          <td class="sev-${a.severity}">${a.severity}</td>
          <td>${a.mitre}</td>
          <td><code>${a.src_ip}</code></td>
          <td><code>${escapeHtml(a.evidence)}</code></td>
          <td>${a.status === 'OPEN' ? `<button class="ack" onclick="ackAlert('${a.id}')">Acknowledge</button>` : 'ACKED'}</td>
        </tr>
      `).join('') || '<tr><td colspan="7">No alerts yet — run attacks from Kali Linux against port 8081.</td></tr>';

      const eb = document.getElementById('events-body');
      eb.innerHTML = data.events.slice(0, 40).map(e => `
        <tr>
          <td><code>${e.timestamp.slice(11,19)}</code></td>
          <td>${e.source}</td>
          <td>${e.event_type}</td>
          <td><code>${e.method || '-'} ${escapeHtml((e.path || '') + (e.query ? '?' + e.query : ''))}</code></td>
          <td>${e.status || '-'}</td>
          <td><code>${e.src_ip}</code></td>
          <td><code>${escapeHtml((e.user_agent || '') + (e.body ? ' | ' + e.body : ''))}</code></td>
        </tr>
      `).join('') || '<tr><td colspan="7">Waiting for telemetry...</td></tr>';
    }
    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    async function ackAlert(id) {
      await fetch('/api/alerts/ack?id=' + encodeURIComponent(id), { method: 'POST' });
      refreshData();
    }
    async function clearLogs() {
      await fetch('/api/clear', { method: 'POST' });
      refreshData();
    }
    refreshData();
    setInterval(refreshData, 2500);
  </script>
</body>
</html>
"""


class SiemHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/":
            raw = SIEM_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif parsed.path == "/api/dashboard":
            with STATE_LOCK:
                alerts_list = list(ALERTS)
                events_list = list(RECENT_EVENTS)
            crit_high = sum(1 for a in alerts_list if a["severity"] in ("CRITICAL", "HIGH"))
            open_cnt = sum(1 for a in alerts_list if a["status"] == "OPEN")
            self._json(
                200,
                {
                    "stats": {
                        "total_events": len(events_list),
                        "total_alerts": len(alerts_list),
                        "critical_high": crit_high,
                        "open_alerts": open_cnt,
                    },
                    "alerts": alerts_list,
                    "events": events_list,
                },
            )
        else:
            self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/api/alerts/ack":
            params = urllib.parse.parse_qs(parsed.query)
            aid = params.get("id", [""])[0]
            with STATE_LOCK:
                for a in ALERTS:
                    if a["id"] == aid:
                        a["status"] = "ACKED"
            self._json(200, {"ok": True})
        elif parsed.path == "/api/ingest":
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(min(length, 16384)).decode("utf-8", errors="replace")
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid_json"})
                return
            result = ingest_event(payload)
            self._json(200, result)
        elif parsed.path == "/api/clear":
            with STATE_LOCK:
                RECENT_EVENTS.clear()
                ALERTS.clear()
                FAILED_LOGINS_BY_IP.clear()
                NOT_FOUND_BY_IP.clear()
            self._json(200, {"cleared": True})
        else:
            self._json(404, {"error": "not_found"})


class SyslogUDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        msg = self.request[0].decode("utf-8", errors="replace").strip()
        src_ip = self.client_address[0]
        ev_type = "auth_failed" if "failed password" in msg.lower() else "syslog"
        ingest_event(
            {
                "source": "syslog-udp",
                "event_type": ev_type,
                "method": "SYSLOG",
                "path": "/syslog",
                "query": "",
                "body": msg,
                "status": 0,
                "src_ip": src_ip,
                "user_agent": "syslog-5514",
            }
        )


def run_servers(host: str, target_port: int, siem_port: int, syslog_port: int) -> None:
    target_srv = ThreadingHTTPServer((host, target_port), TargetHandler)
    siem_srv = ThreadingHTTPServer((host, siem_port), SiemHandler)
    syslog_srv = socketserver.ThreadingUDPServer((host, syslog_port), SyslogUDPHandler)

    t1 = threading.Thread(target=target_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=siem_srv.serve_forever, daemon=True)
    t3 = threading.Thread(target=syslog_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()
    t3.start()

    print(f"[SOC LAB ACTIVE] Vulnerable Target : http://{host}:{target_port}")
    print(f"[SOC LAB ACTIVE] SIEM Alert Console: http://{host}:{siem_port}")
    print(f"[SOC LAB ACTIVE] Syslog UDP Collector: {host}:{syslog_port}")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down SOC Lab...")
        target_srv.shutdown()
        siem_srv.shutdown()
        syslog_srv.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC Lab Local SIEM + Practice Target")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--target-port", type=int, default=8081)
    parser.add_argument("--siem-port", type=int, default=8082)
    parser.add_argument("--syslog-port", type=int, default=5514)
    args = parser.parse_args()
    run_servers(args.host, args.target_port, args.siem_port, args.syslog_port)
