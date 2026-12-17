# Home SOC Lab — Kali + SIEM + Detection Engineering

Self-contained, Kali-ready **Security Operations Center (SOC) Lab** with a real-time SIEM Alert Console, Syslog UDP collector, intentionally vulnerable practice web target, Wazuh &amp; Suricata detection rules, and automated Kali attack verification scripts.

## Architecture

| Component | Port / Path | Purpose |
| :--- | :--- | :--- |
| **Practice Web Target** | `http://0.0.0.0:8081` | Receives authorized Kali scans, brute-force, SQLi, XSS, LFI &amp; CMDi tests |
| **SOC SIEM Console** | `http://0.0.0.0:8082` | Live telemetry table, MITRE ATT&amp;CK alert rules (`SOC-101`–`SOC-107`), triage workflow |
| **Syslog UDP Collector** | `UDP 5514` | Receives forwarded Linux/Kali/Suricata syslog events |
| **Wazuh &amp; Suricata Rules** | `rules/` | Production-style `wazuh_local_rules.xml` &amp; `suricata_lab.rules` for VM/Docker labs |
| **Kali Test Suite** | `scripts/kali_attack_tests.sh` | Simulates 7 MITRE-mapped attack scenarios from Kali Linux |

## Quick Activation

### Windows (PowerShell)
```powershell
cd E:\soc-lab
.\start_soc_lab.ps1
```

### Kali Linux / WSL / Ubuntu
```bash
python3 lab/soc_lab_server.py --host 0.0.0.0 --target-port 8081 --siem-port 8082 --syslog-port 5514
```

Open **`http://127.0.0.1:8082`** in your browser for the live SIEM Alert Console.

## Test From Kali Linux

```bash
chmod +x scripts/kali_attack_tests.sh
./scripts/kali_attack_tests.sh <WINDOWS_HOST_OR_LAB_IP> 8081
```

## Verify Locally (Zero-Config Self-Test)

```bash
python scripts/test_lab_locally.py
```

See `E:\SOC_Lab_Complete_Guide.pdf` for the full walkthrough covering purpose, activation, usage, and Kali testing steps.
