"""
report_generator.py
--------------------
Generates a human-readable investigation report summarizing detected threats.
Simulates the kind of incident report a SOC analyst would produce after
reviewing SIEM alerts.
"""

import json
from datetime import datetime
from collections import Counter

def generate_report(alerts_path="alerts/detected_alerts.json",
                     output_path="reports/investigation_report.txt"):
    with open(alerts_path, "r") as f:
        alerts = json.load(f)

    category_counts = Counter(a["category"] for a in alerts)
    severity_counts = Counter(a["severity"] for a in alerts)
    unique_ips = sorted({a["src_ip"] for a in alerts})

    lines = []
    lines.append("=" * 70)
    lines.append("SECURITY INCIDENT INVESTIGATION REPORT")
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("=" * 70)
    lines.append("")
    lines.append("1. EXECUTIVE SUMMARY")
    lines.append("-" * 70)
    lines.append(f"Total alerts generated during this monitoring cycle: {len(alerts)}")
    lines.append(f"Critical: {severity_counts.get('CRITICAL', 0)} | "
                  f"High: {severity_counts.get('HIGH', 0)} | "
                  f"Medium: {severity_counts.get('MEDIUM', 0)} | "
                  f"Low: {severity_counts.get('LOW', 0)}")
    lines.append("")
    lines.append("2. THREAT CATEGORY BREAKDOWN")
    lines.append("-" * 70)
    for cat, count in category_counts.most_common():
        lines.append(f"  - {cat}: {count} incident(s)")
    lines.append("")
    lines.append("3. SOURCE IPs INVOLVED")
    lines.append("-" * 70)
    for ip in unique_ips:
        lines.append(f"  - {ip}")
    lines.append("")
    lines.append("4. DETAILED FINDINGS")
    lines.append("-" * 70)
    for i, alert in enumerate(alerts, start=1):
        lines.append(f"\n  Finding #{i}: {alert['category']} [{alert['severity']}]")
        lines.append(f"    Description : {alert['description']}")
        lines.append(f"    Source      : {alert['src_ip']}")
        lines.append(f"    Timeframe   : {alert['first_seen']} -> {alert['last_seen']}")
        lines.append(f"    Recommended Action: {recommend_action(alert['category'])}")
    lines.append("")
    lines.append("=" * 70)
    lines.append("END OF REPORT")
    lines.append("=" * 70)

    report_text = "\n".join(lines)
    with open(output_path, "w") as f:
        f.write(report_text)

    print(f"[+] Investigation report saved -> {output_path}")
    return report_text


def recommend_action(category):
    actions = {
        "Brute Force Attack": "Block source IP, enforce account lockout policy, enable MFA.",
        "Port Scan": "Block scanning IP at firewall, review exposed services, enable IDS rules.",
        "SQL Injection Attempt": "Block source IP, patch input validation, deploy WAF rule.",
        "Impossible Travel": "Force password reset, verify with user, review session tokens."
    }
    return actions.get(category, "Review activity manually and escalate if needed.")


if __name__ == "__main__":
    report = generate_report()
    print("\n" + report)
