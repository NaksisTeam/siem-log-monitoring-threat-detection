"""
log_generator.py
-----------------
Simulates realistic security logs (auth attempts, firewall traffic, web access)
so the SIEM tool has data to analyze. In a real environment, these logs would
come from actual servers, firewalls, IDS/IPS, or syslog servers.
"""

import random
import json
from datetime import datetime, timedelta

USERS = ["admin", "jdoe", "asharma", "rkumar", "svc_backup", "root", "guest"]
IPS_INTERNAL = ["192.168.1.10", "192.168.1.15", "192.168.1.22", "10.0.0.5"]
IPS_EXTERNAL = ["45.227.255.206", "103.21.244.10", "185.220.101.5",
                "8.8.8.8", "203.0.113.12", "198.51.100.4"]
ENDPOINTS = ["/login", "/admin", "/api/users", "/dashboard", "/checkout", "/wp-admin"]

def random_timestamp(base_time, max_offset_minutes=180):
    return base_time + timedelta(minutes=random.randint(0, max_offset_minutes))

def generate_auth_logs(base_time, count=200):
    """Simulate authentication logs, including a brute-force attack pattern."""
    logs = []

    # Normal successful logins
    for _ in range(count):
        ts = random_timestamp(base_time)
        logs.append({
            "timestamp": ts.isoformat(),
            "log_type": "auth",
            "event": "login_success",
            "user": random.choice(USERS),
            "src_ip": random.choice(IPS_INTERNAL),
            "status": "SUCCESS"
        })

    # Injected brute-force attack: many failed logins from one external IP
    attacker_ip = "185.220.101.5"
    attack_start = base_time + timedelta(minutes=45)
    for i in range(35):
        ts = attack_start + timedelta(seconds=i * 8)
        logs.append({
            "timestamp": ts.isoformat(),
            "log_type": "auth",
            "event": "login_failed",
            "user": "admin",
            "src_ip": attacker_ip,
            "status": "FAILED"
        })

    # Injected impossible-travel scenario: same user, two distant IPs, short time
    ts1 = base_time + timedelta(minutes=10)
    ts2 = ts1 + timedelta(minutes=3)
    logs.append({"timestamp": ts1.isoformat(), "log_type": "auth", "event": "login_success",
                 "user": "asharma", "src_ip": "103.21.244.10", "status": "SUCCESS"})
    logs.append({"timestamp": ts2.isoformat(), "log_type": "auth", "event": "login_success",
                 "user": "asharma", "src_ip": "45.227.255.206", "status": "SUCCESS"})

    return logs

def generate_firewall_logs(base_time, count=150):
    """Simulate firewall/network logs, including a port scan pattern."""
    logs = []

    for _ in range(count):
        ts = random_timestamp(base_time)
        logs.append({
            "timestamp": ts.isoformat(),
            "log_type": "firewall",
            "src_ip": random.choice(IPS_INTERNAL + IPS_EXTERNAL),
            "dst_ip": random.choice(IPS_INTERNAL),
            "dst_port": random.choice([80, 443, 22, 3389, 53]),
            "action": "ALLOW"
        })

    # Injected port scan: one IP hitting many ports rapidly
    scanner_ip = "198.51.100.4"
    scan_start = base_time + timedelta(minutes=70)
    for i, port in enumerate(range(20, 70)):
        ts = scan_start + timedelta(seconds=i * 2)
        logs.append({
            "timestamp": ts.isoformat(),
            "log_type": "firewall",
            "src_ip": scanner_ip,
            "dst_ip": "192.168.1.10",
            "dst_port": port,
            "action": "DENY"
        })

    return logs

def generate_web_logs(base_time, count=120):
    """Simulate web server logs, including SQL injection attempts."""
    logs = []

    for _ in range(count):
        ts = random_timestamp(base_time)
        logs.append({
            "timestamp": ts.isoformat(),
            "log_type": "web",
            "src_ip": random.choice(IPS_INTERNAL + IPS_EXTERNAL),
            "endpoint": random.choice(ENDPOINTS),
            "method": random.choice(["GET", "POST"]),
            "status_code": random.choice([200, 200, 200, 301, 404]),
            "user_agent": "Mozilla/5.0"
        })

    # Injected SQL injection attempts
    attacker_ip = "45.227.255.206"
    sqli_payloads = ["' OR '1'='1", "' UNION SELECT NULL--", "admin'--", "1; DROP TABLE users"]
    for i, payload in enumerate(sqli_payloads):
        ts = base_time + timedelta(minutes=100 + i)
        logs.append({
            "timestamp": ts.isoformat(),
            "log_type": "web",
            "src_ip": attacker_ip,
            "endpoint": f"/login?user={payload}",
            "method": "GET",
            "status_code": 500,
            "user_agent": "sqlmap/1.6"
        })

    return logs

def main():
    base_time = datetime.now() - timedelta(hours=3)

    all_logs = (
        generate_auth_logs(base_time)
        + generate_firewall_logs(base_time)
        + generate_web_logs(base_time)
    )
    all_logs.sort(key=lambda x: x["timestamp"])

    output_path = "logs/security_logs.json"
    with open(output_path, "w") as f:
        json.dump(all_logs, f, indent=2)

    print(f"[+] Generated {len(all_logs)} log entries -> {output_path}")

if __name__ == "__main__":
    main()
