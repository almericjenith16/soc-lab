"""
Automated local verification test for SOC Lab SIEM & Practice Target.
Spins up the server on ephemeral ports, simulates all attack categories + UDP syslog,
and verifies every expected MITRE ATT&CK alert rule triggers cleanly.
"""

from __future__ import annotations

import json
import socket
import socketserver
import sys
import threading
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lab"))

import soc_lab_server as srv  # noqa: E402


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_get(url: str, headers: dict | None = None) -> int:
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "SOC-Test-Client"})
    try:
        with OPENER.open(req, timeout=3) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def http_post(url: str, data: dict) -> int:
    encoded = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(url, data=encoded, method="POST")
    try:
        with OPENER.open(req, timeout=3) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def main() -> None:
    target_srv = ThreadingHTTPServer(("127.0.0.1", 0), srv.TargetHandler)
    siem_srv = ThreadingHTTPServer(("127.0.0.1", 0), srv.SiemHandler)
    syslog_srv = socketserver.ThreadingUDPServer(("127.0.0.1", 0), srv.SyslogUDPHandler)

    t_port = target_srv.server_address[1]
    s_port = siem_srv.server_address[1]
    u_port = syslog_srv.server_address[1]

    for s in (target_srv, siem_srv, syslog_srv):
        threading.Thread(target=s.serve_forever, daemon=True).start()

    try:
        base_target = f"http://127.0.0.1:{t_port}"
        base_siem = f"http://127.0.0.1:{s_port}"

        # Clear initial state
        http_post(f"{base_siem}/api/clear", {})

        # 1. Scanner UA + 10x 404 enumeration
        for i in range(10):
            http_get(f"{base_target}/missing_{i}", {"User-Agent": "Gobuster/3.6"})

        # 2. Sensitive admin endpoint
        assert http_get(f"{base_target}/admin") == 403

        # 3. SQLi
        http_get(f"{base_target}/search?q=" + urllib.parse.quote("' OR 1=1 UNION SELECT 1,2--"))

        # 4. XSS
        http_get(f"{base_target}/search?q=" + urllib.parse.quote("<script>alert(1)</script>"))

        # 5. LFI
        http_get(f"{base_target}/file?path=" + urllib.parse.quote("../../../../etc/passwd"))

        # 6. Command Injection
        http_get(f"{base_target}/api/ping?host=" + urllib.parse.quote("127.0.0.1; whoami"))

        # 7. 5 failed logins -> Brute Force alert
        for i in range(5):
            assert http_post(f"{base_target}/login", {"username": "admin", "password": f"bad{i}"}) == 401

        # 8. UDP Syslog test
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(b"<38>sshd[1234]: Failed password for root from 10.0.0.5 port 22", ("127.0.0.1", u_port))
        sock.close()

        # Fetch SIEM dashboard JSON
        with OPENER.open(f"{base_siem}/api/dashboard", timeout=3) as resp:
            dashboard = json.loads(resp.read().decode("utf-8"))

        rule_ids = {a["rule_id"] for a in dashboard["alerts"]}
        expected = {"SOC-101", "SOC-102", "SOC-103", "SOC-104", "SOC-105", "SOC-106", "SOC-106B", "SOC-107"}
        missing = expected - rule_ids
        assert not missing, f"Missing expected alert rules: {missing}"

        print("PASSED: All SOC Lab rules triggered cleanly:", sorted(rule_ids))
        print("Total events logged:", dashboard["stats"]["total_events"])
        print("Total alerts generated:", dashboard["stats"]["total_alerts"])
    finally:
        target_srv.shutdown()
        siem_srv.shutdown()
        syslog_srv.shutdown()


if __name__ == "__main__":
    main()
