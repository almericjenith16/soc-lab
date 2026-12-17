#!/usr/bin/env bash
# Authorized SOC Lab Attack Simulation Script (Run from Kali Linux)
# Usage: ./scripts/kali_attack_tests.sh <LAB_HOST_IP> [TARGET_PORT]

set -euo pipefail

TARGET_IP="${1:-127.0.0.1}"
TARGET_PORT="${2:-8081}"
BASE_URL="http://${TARGET_IP}:${TARGET_PORT}"

echo "[*] Running authorized SOC Lab verification tests against ${BASE_URL}"

echo "[1/7] Recon: Nmap TCP Port & Service Scan..."
if command -v nmap >/dev/null 2>&1; then
  nmap -sT -sV -p "${TARGET_PORT},8082" "${TARGET_IP}" || true
else
  echo "    (nmap not installed, skipping nmap step)"
fi

echo "[2/7] Recon: Automated Scanner User-Agent + 404 Directory Enumeration..."
for i in $(seq 1 11); do
  curl -s -o /dev/null -A "Gobuster/3.6" "${BASE_URL}/hidden_dir_${i}"
done

echo "[3/7] Sensitive Endpoint Probe (/admin, /.env)..."
curl -s -o /dev/null "${BASE_URL}/admin"
curl -s -o /dev/null "${BASE_URL}/.env"

echo "[4/7] SQL Injection Probe (SOC-102)..."
curl -s -o /dev/null -G --data-urlencode "q=' OR 1=1 UNION SELECT 1,2,3--" "${BASE_URL}/search"

echo "[5/7] Cross-Site Scripting (XSS) Probe (SOC-103)..."
curl -s -o /dev/null -G --data-urlencode "q=<script>alert('soc-lab')</script>" "${BASE_URL}/search"

echo "[6/7] Path Traversal & OS Command Injection Probes (SOC-104, SOC-105)..."
curl -s -o /dev/null -G --data-urlencode "path=../../../../etc/passwd" "${BASE_URL}/file"
curl -s -o /dev/null -G --data-urlencode "host=127.0.0.1; whoami" "${BASE_URL}/api/ping"

echo "[7/7] Brute-Force Login Burst (SOC-101)..."
for attempt in 1 2 3 4 5 6; do
  curl -s -o /dev/null -X POST -d "username=admin&password=wrong${attempt}" "${BASE_URL}/login"
done

echo "[+] All 7 test scenarios sent! Open http://${TARGET_IP}:8082 to triage the triggered alerts."
