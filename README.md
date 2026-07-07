# SIEM Log Monitoring & Threat Detection System

A Python-based Security Information and Event Management (SIEM) tool that simulates
real-world security log monitoring, applies rule-based correlation to detect threats,
generates real-time alerts, and produces analyst-style investigation reports.

Built to demonstrate core SOC analyst / security analyst skills: log analysis,
threat detection logic, alert triage, and incident reporting.

## Features

- **Log Collection** — Simulates authentication, firewall, and web server logs
  (mirrors what a real SIEM would ingest via syslog/agents).
- **Threat Detection Engine** — Rule-based correlation logic to detect:
  - Brute-force login attacks (multiple failed logins in a short window)
  - Port scanning (one source IP probing many ports rapidly)
  - SQL Injection attempts (malicious payloads in web requests)
  - Impossible travel (same user authenticating from geographically
    distant IPs within minutes — excludes normal internal IP roaming)
- **Real-Time Alerting** — Color-coded, severity-ranked alerts (CRITICAL / HIGH /
  MEDIUM / LOW) printed to console, plus persistent alert history.
- **Investigation Reporting** — Auto-generates a SOC-style incident report with
  executive summary, threat breakdown, source IPs, and recommended remediation
  actions per finding.

## Project Structure

```
siem-project/
├── main.py                 # Orchestrates the full pipeline end-to-end
├── log_generator.py        # Simulates/collects security logs
├── detection_engine.py     # Core correlation rules / threat detection logic
├── alert_manager.py        # Real-time alert display + alert history logging
├── report_generator.py     # Investigation report generator
├── logs/                   # Generated raw security logs (JSON)
├── alerts/                 # Detected alerts + alert history (JSON)
└── reports/                # Investigation reports (TXT)
```

## How to Run

```bash
python3 main.py
```

This runs the entire pipeline: log generation → detection → alerting → reporting.
Or run each stage independently:

```bash
python3 log_generator.py       # Step 1: generate logs
python3 detection_engine.py    # Step 2: analyze logs, detect threats
python3 alert_manager.py       # Step 3: display real-time alerts
python3 report_generator.py    # Step 4: generate investigation report
```

## Sample Output

```
[ALERT #1] CRITICAL - SQL Injection Attempt
   Description : Malicious payload detected from 45.227.255.206 targeting /login?user=' OR '1'='1
   Source IP   : 45.227.255.206
   Event Count : 1

[ALERT #5] HIGH - Brute Force Attack
   Description : 35 failed login attempts from 185.220.101.5 within 5 minutes (target user: admin)
   Source IP   : 185.220.101.5
   Event Count : 35

ALERT SUMMARY
CRITICAL  : 4
HIGH      : 4
MEDIUM    : 0
LOW       : 0
TOTAL     : 8
```

## Detection Logic Overview

| Threat Type        | Detection Rule                                              |
|---------------------|---------------------------------------------------------------|
| Brute Force         | ≥10 failed logins from same IP within 5 minutes               |
| Port Scan           | ≥15 distinct ports hit by same IP within 5 minutes             |
| SQL Injection       | Known malicious SQL patterns in web request endpoints          |
| Impossible Travel   | Same user logs in from two non-internal IPs within 10 minutes  |

## Tech Stack

- Python 3 (standard library only — `json`, `datetime`, `collections`)
- No external dependencies required

## Resume / Portfolio Bullet (Suggested)

> **SIEM Log Monitoring and Threat Detection** — Built a Python-based SIEM tool that
> monitors and analyzes security logs (auth, firewall, web), applies rule-based
> correlation to detect brute-force attacks, port scans, SQL injection attempts, and
> impossible-travel anomalies, and generates real-time severity-ranked alerts and
> analyst-style investigation reports with remediation recommendations.

## Future Enhancements

- Integrate with real log sources (Windows Event Logs, syslog, Apache/Nginx logs)
- Add a web dashboard (Flask/Streamlit) for visual monitoring
- Email/Slack alert notifications
- MITRE ATT&CK technique mapping for each detection rule
- Machine learning-based anomaly detection for unknown threat patterns
