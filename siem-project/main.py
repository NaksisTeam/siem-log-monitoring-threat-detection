"""
main.py
-------
Orchestrates the full SIEM pipeline end-to-end:
  1. Generate/collect logs
  2. Run detection engine (correlation rules)
  3. Display real-time alerts
  4. Generate investigation report

Run this single file to see the entire project in action.
"""

import subprocess
import sys
import os

os.chdir(os.path.dirname(os.path.abspath(__file__)))

STEPS = [
    ("Collecting & simulating security logs", "log_generator.py"),
    ("Running threat detection engine", "detection_engine.py"),
    ("Generating real-time alerts", "alert_manager.py"),
    ("Generating investigation report", "report_generator.py"),
]

def run_step(description, script):
    print(f"\n>>> {description} ({script}) ...")
    result = subprocess.run([sys.executable, script], capture_output=False,
                             cwd=os.path.dirname(os.path.abspath(__file__)))
    if result.returncode != 0:
        print(f"[!] Step failed: {script}")
        sys.exit(1)

def main():
    print("#" * 70)
    print("#  SIEM LOG MONITORING & THREAT DETECTION - FULL PIPELINE RUN")
    print("#" * 70)

    for description, script in STEPS:
        run_step(description, script)

    print("\n[+] Pipeline complete. Check the 'alerts/' and 'reports/' folders for output.")

if __name__ == "__main__":
    main()
