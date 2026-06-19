"""
detection_engine.py
--------------------
Core SIEM detection logic. Reads collected logs and applies rule-based
correlation to identify suspicious activity, similar to how real SIEM
platforms (Splunk, QRadar, Sentinel) use correlation rules.

Detections implemented:
1. Brute-force login attempts (multiple failed logins, same user/IP, short window)
2. Port scanning (many distinct ports hit by same source IP in short window)
3. SQL Injection attempts (malicious patterns in web request endpoints)
4. Impossible travel (same user logging in from distant IPs within minutes)
"""

import json
from datetime import datetime
from collections import defaultdict

# ---------- Configurable thresholds (tune like real SIEM correlation rules) ----------
BRUTE_FORCE_THRESHOLD = 10        # failed logins
BRUTE_FORCE_WINDOW_MIN = 5        # within this many minutes
PORT_SCAN_THRESHOLD = 15          # distinct ports
PORT_SCAN_WINDOW_MIN = 5          # within this many minutes
IMPOSSIBLE_TRAVEL_WINDOW_MIN = 10 # minutes
SQLI_PATTERNS = ["' or", "union select", "--", "drop table", "1=1"]

# Internal/trusted network ranges -- movement between these is normal (e.g. wifi
# roaming, VPN, office floors) and should NOT trigger impossible travel alerts.
# Only flag travel that involves an external/public IP, which indicates the
# login geographically could not have happened that fast.
INTERNAL_IP_PREFIXES = ("192.168.", "10.")


def is_internal_ip(ip):
    return ip.startswith(INTERNAL_IP_PREFIXES)


def load_logs(path):
    with open(path, "r") as f:
        return json.load(f)


def parse_time(ts):
    return datetime.fromisoformat(ts)


def detect_brute_force(logs):
    """Flag repeated failed logins from the same IP targeting the same/any user."""
    alerts = []
    failed_by_ip = defaultdict(list)

    for log in logs:
        if log["log_type"] == "auth" and log["status"] == "FAILED":
            failed_by_ip[log["src_ip"]].append(log)

    for ip, attempts in failed_by_ip.items():
        attempts.sort(key=lambda x: x["timestamp"])
        for i in range(len(attempts)):
            window_start = parse_time(attempts[i]["timestamp"])
            window = [a for a in attempts
                      if 0 <= (parse_time(a["timestamp"]) - window_start).total_seconds() / 60
                      <= BRUTE_FORCE_WINDOW_MIN]
            if len(window) >= BRUTE_FORCE_THRESHOLD:
                alerts.append({
                    "severity": "HIGH",
                    "category": "Brute Force Attack",
                    "description": f"{len(window)} failed login attempts from {ip} "
                                    f"within {BRUTE_FORCE_WINDOW_MIN} minutes "
                                    f"(target user: {window[0]['user']})",
                    "src_ip": ip,
                    "first_seen": window[0]["timestamp"],
                    "last_seen": window[-1]["timestamp"],
                    "event_count": len(window)
                })
                break  # one alert per IP is enough for this demo
    return alerts


def detect_port_scan(logs):
    """Flag a source IP touching many distinct destination ports rapidly."""
    alerts = []
    fw_by_ip = defaultdict(list)

    for log in logs:
        if log["log_type"] == "firewall":
            fw_by_ip[log["src_ip"]].append(log)

    for ip, events in fw_by_ip.items():
        events.sort(key=lambda x: x["timestamp"])
        if not events:
            continue
        window_start = parse_time(events[0]["timestamp"])
        window = [e for e in events
                  if (parse_time(e["timestamp"]) - window_start).total_seconds() / 60
                  <= PORT_SCAN_WINDOW_MIN]
        distinct_ports = {e["dst_port"] for e in window}
        if len(distinct_ports) >= PORT_SCAN_THRESHOLD:
            alerts.append({
                "severity": "MEDIUM",
                "category": "Port Scan",
                "description": f"{ip} probed {len(distinct_ports)} distinct ports "
                                f"on {window[0]['dst_ip']} within {PORT_SCAN_WINDOW_MIN} minutes",
                "src_ip": ip,
                "first_seen": window[0]["timestamp"],
                "last_seen": window[-1]["timestamp"],
                "event_count": len(window)
            })
    return alerts


def detect_sql_injection(logs):
    """Flag web requests containing common SQL injection patterns."""
    alerts = []
    for log in logs:
        if log["log_type"] != "web":
            continue
        endpoint_lower = log["endpoint"].lower()
        for pattern in SQLI_PATTERNS:
            if pattern in endpoint_lower:
                alerts.append({
                    "severity": "CRITICAL",
                    "category": "SQL Injection Attempt",
                    "description": f"Malicious payload detected from {log['src_ip']} "
                                    f"targeting {log['endpoint']}",
                    "src_ip": log["src_ip"],
                    "first_seen": log["timestamp"],
                    "last_seen": log["timestamp"],
                    "event_count": 1
                })
                break
    return alerts


def detect_impossible_travel(logs):
    """Flag the same user authenticating from two different IPs too quickly."""
    alerts = []
    logins_by_user = defaultdict(list)

    for log in logs:
        if log["log_type"] == "auth" and log["status"] == "SUCCESS":
            logins_by_user[log["user"]].append(log)

    for user, events in logins_by_user.items():
        events.sort(key=lambda x: x["timestamp"])
        for i in range(1, len(events)):
            prev, curr = events[i - 1], events[i]
            if prev["src_ip"] == curr["src_ip"]:
                continue
            # Skip internal-to-internal movement (normal roaming, not a threat)
            if is_internal_ip(prev["src_ip"]) and is_internal_ip(curr["src_ip"]):
                continue
            minutes_apart = (parse_time(curr["timestamp"]) - parse_time(prev["timestamp"])).total_seconds() / 60
            if 0 < minutes_apart <= IMPOSSIBLE_TRAVEL_WINDOW_MIN:
                alerts.append({
                    "severity": "HIGH",
                    "category": "Impossible Travel",
                    "description": f"User '{user}' logged in from {prev['src_ip']} then "
                                    f"{curr['src_ip']} within {minutes_apart:.1f} minutes",
                    "src_ip": f"{prev['src_ip']} -> {curr['src_ip']}",
                    "first_seen": prev["timestamp"],
                    "last_seen": curr["timestamp"],
                    "event_count": 2
                })
    return alerts


def run_all_detections(log_path):
    logs = load_logs(log_path)
    print(f"[+] Loaded {len(logs)} log entries for analysis")

    all_alerts = []
    all_alerts += detect_brute_force(logs)
    all_alerts += detect_port_scan(logs)
    all_alerts += detect_sql_injection(logs)
    all_alerts += detect_impossible_travel(logs)

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    all_alerts.sort(key=lambda x: severity_order.get(x["severity"], 4))

    return all_alerts


if __name__ == "__main__":
    alerts = run_all_detections("logs/security_logs.json")
    with open("alerts/detected_alerts.json", "w") as f:
        json.dump(alerts, f, indent=2)
    print(f"[+] Detection complete. {len(alerts)} alerts generated -> alerts/detected_alerts.json")
