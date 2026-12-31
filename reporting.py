import json
from pathlib import Path
from html import escape

REPORT_DIR = Path(__file__).parent / "reports"

def save_json(report):
    REPORT_DIR.mkdir(exist_ok=True)
    path = REPORT_DIR / "scan_report.json"
    with path.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    return path

def save_pdf(report):
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import inch

    REPORT_DIR.mkdir(exist_ok=True)
    path = REPORT_DIR / "scan_report.pdf"
    doc = SimpleDocTemplate(str(path), pagesize=letter)
    styles = getSampleStyleSheet()
    def safe(value):
        return escape(str(value), quote=False)

    story = [
        Paragraph("Automated Bug Finder - Scan Report", styles["Title"]),
        Spacer(1, 0.15 * inch),
        Paragraph(f"Target: {safe(report.get('target', 'N/A'))}", styles["Normal"]),
        Paragraph(f"Generated: {safe(report.get('generated_at', 'N/A'))}", styles["Normal"]),
        Paragraph(f"Pages reviewed: {report.get('pages_scanned', 0)}", styles["Normal"]),
        Spacer(1, 0.15 * inch),
    ]
    for item in report.get("findings", []):
        story.append(Paragraph(f"<b>{safe(item.get('severity','Info'))}: {safe(item.get('title','Finding'))}</b>", styles["Heading3"]))
        story.append(Paragraph(safe(item.get("detail", "")), styles["BodyText"]))
        story.append(Paragraph(f"URL: {safe(item.get('url',''))}", styles["BodyText"]))
        story.append(Paragraph(f"Recommendation: {safe(item.get('recommendation',''))}", styles["BodyText"]))
        for label, key in (("Category", "category"), ("Confidence", "confidence"),
                           ("Evidence", "evidence"), ("Impact", "impact"), ("Detected", "timestamp")):
            story.append(Paragraph(f"{label}: {safe(item.get(key, ''))}", styles["BodyText"]))
        story.append(Spacer(1, 0.1 * inch))
    doc.build(story)
    return path


def save_html(report):
    REPORT_DIR.mkdir(exist_ok=True)
    path = REPORT_DIR / "scan_report.html"
    cards = "".join(
        f"<section><h2>[{escape(f['severity'])}] {escape(f['title'])}</h2>"
        + "".join(f"<p><b>{label}:</b> {escape(str(f.get(key, '')))}</p>" for label, key in (
            ("Category", "category"), ("Confidence", "confidence"), ("Method", "method"),
            ("Description", "detail"), ("Evidence", "evidence"), ("Impact", "impact"),
            ("Remediation", "recommendation"), ("Detected", "timestamp")))
        + f"<p><b>Affected:</b> {escape(', '.join(f.get('affected_urls', [f['url']])))}</p></section>"
        for f in report["findings"])
    path.write_text(
        "<!doctype html><meta charset='utf-8'><title>Scan report</title><style>"
        "body{font-family:sans-serif;background:#0b1426;color:#e6edf7;max-width:900px;margin:auto;padding:20px;"
        "overflow-wrap:anywhere}h1{color:#35d07f}section{background:#15213a;border-left:4px solid #35d07f;"
        "padding:1px 16px;margin:14px 0}</style><h1>Automated Bug Finder 2.0</h1>"
        f"<p>{escape(report['target'])} | {escape(report['generated_at'])} | "
        f"{report['pages_scanned']} pages | {len(report['findings'])} findings</p>"
        f"<p>{escape(report['note'])}</p>{cards}", encoding="utf-8")
    return path
