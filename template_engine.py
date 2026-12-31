import json
from pathlib import Path

def load_templates():
    path = Path(__file__).parent / "templates" / "checks.json"
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)

def run_passive_templates(response):
    findings = []
    body = response.text.lower()
    for item in load_templates():
        if item["match"].lower() in body:
            findings.append({
                "title": item["title"],
                "severity": item["severity"],
                "detail": item["detail"],
                "url": response.url,
                "recommendation": item["recommendation"],
            })
    return findings
