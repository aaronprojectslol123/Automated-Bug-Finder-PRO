from collections import Counter
from pathlib import Path
import json

def load_report():
    path = Path(__file__).parent / "reports" / "scan_report.json"
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)

def format_dashboard(report):
    if not report:
        return "No scan report found. Run a scan first."
    counts = Counter(item.get("severity", "Info") for item in report.get("findings", []))
    lines = [
        "AUTOMATED BUG FINDER - DASHBOARD",
        f"Target: {report.get('target', 'N/A')}",
        f"Pages scanned: {report.get('pages_scanned', 0)}",
        f"Total indicators: {len(report.get('findings', []))}",
        "",
        "Severity summary:"
    ]
    for level in ("Critical", "High", "Medium", "Low", "Info"):
        lines.append(f"  {level}: {counts.get(level, 0)}")
    return "\n".join(lines)
