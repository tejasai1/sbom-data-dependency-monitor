"""Print a short summary of every scan report in the reports folder.

Run from the project folder:
    python case_study/summarize_scans.py

For each target it shows the newest report's summary (packages and
vulnerabilities by severity), so the numbers can be copied into the
case study results table.
"""
import glob
import json
import os

REPORTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports")

newest = {}
for path in glob.glob(os.path.join(REPORTS, "*.json")):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        continue
    if not isinstance(data, dict) or not isinstance(data.get("summary"), dict):
        continue  # not a scan report (for example an impact report)
    name = data.get("target") or data.get("source") or data.get("repository") or os.path.basename(path)
    mtime = os.path.getmtime(path)
    if name not in newest or mtime > newest[name][0]:
        newest[name] = (mtime, data["summary"])

for name in sorted(newest, key=lambda n: str(n).lower()):
    summary = newest[name][1]
    parts = []
    for key, value in summary.items():
        if isinstance(value, dict):
            inner = ", ".join(f"{k}={v}" for k, v in value.items())
            parts.append(f"{key}: {inner}")
        else:
            parts.append(f"{key}={value}")
    print(f"{name} | " + " | ".join(parts))

print(f"\n{len(newest)} targets")
