"""
alert_manager.py
-----------------
Takes detected alerts and presents them like a real-time SOC alert feed,
with severity color-coding and a summary dashboard view in the terminal.
Also logs alerts to a persistent file (simulating alert history/SIEM case mgmt).
"""

import json
from datetime import datetime

COLORS = {
    "CRITICAL": "\033[91m",   # red
    "HIGH": "\033[93m",       # yellow
    "MEDIUM": "\033[94m",     # blue
    "LOW": "\033[92m",        # green
    "RESET": "\033[0m"
}

def print_banner():
    print("=" * 70)
    print("  SIEM LOG MONITORING & THREAT DETECTION SYSTEM")
    print(f"  Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)

def print_alert(alert, index):
    color = COLORS.get(alert["severity"], "")
    reset = COLORS["RESET"]
    print(f"\n{color}[ALERT #{index}] {alert['severity']} - {alert['category']}{reset}")
    print(f"   Description : {alert['description']}")
    print(f"   Source IP   : {alert['src_ip']}")
    print(f"   First Seen  : {alert['first_seen']}")
    print(f"   Last Seen   : {alert['last_seen']}")
    print(f"   Event Count : {alert['event_count']}")

def print_summary(alerts):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1

    print("\n" + "-" * 70)
    print("  ALERT SUMMARY")
    print("-" * 70)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        color = COLORS.get(sev, "")
        print(f"  {color}{sev:<10}{COLORS['RESET']}: {counts[sev]}")
    print(f"  {'TOTAL':<10}: {len(alerts)}")
    print("-" * 70)

def main():
    with open("alerts/detected_alerts.json", "r") as f:
        alerts = json.load(f)

    print_banner()

    if not alerts:
        print("\n[+] No threats detected. All systems normal.")
        return

    for i, alert in enumerate(alerts, start=1):
        print_alert(alert, i)

    print_summary(alerts)

    # Persist alert history (simulating SIEM case/incident log)
    history_entry = {
        "scan_timestamp": datetime.now().isoformat(),
        "total_alerts": len(alerts),
        "alerts": alerts
    }
    try:
        with open("alerts/alert_history.json", "r") as f:
            history = json.load(f)
    except FileNotFoundError:
        history = []

    history.append(history_entry)
    with open("alerts/alert_history.json", "w") as f:
        json.dump(history, f, indent=2)

    print(f"\n[+] Alert history saved -> alerts/alert_history.json")

if __name__ == "__main__":
    main()
