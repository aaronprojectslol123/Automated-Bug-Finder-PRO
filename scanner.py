from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
from crawler import crawl, origin
from detectors import check_response, finding
from template_engine import run_passive_templates
from reporting import save_json
from history import save_scan

VERSION = "2.0"


def normalize_url(url):
    url = url.strip()
    if not url:
        raise ValueError("Enter a URL.")
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    parsed.port  # raises ValueError for a bad port
    return url


def scan_target(url, max_pages=10, timeout=8, delay=0.2, on_progress=None):
    url = normalize_url(url)
    max_pages = max(1, min(int(max_pages), 100))
    session = requests.Session()
    session.headers["User-Agent"] = f"AutomatedBugFinder/{VERSION} (authorized passive scanner)"
    others = []
    pages = crawl(url, session, max_pages, timeout, max(delay, 0.1), on_progress, others)
    if not pages and not others:
        raise RuntimeError("Could not connect. Check the URL, the server and your network.")
    if not pages:
        for _, r in others:
            location = r.headers.get("Location", "")
            if location.startswith("http") and origin(location) != origin(url):
                raise RuntimeError(f"Target redirects out of scope to {location}. Scan that URL if you are authorized.")

    found = {}
    now = datetime.now(timezone.utc).isoformat()
    for page_url, response in pages + others:
        items = check_response(response) + run_passive_templates(response)
        if "text/html" in response.headers.get("Content-Type", "").lower():
            for form in BeautifulSoup(response.text, "html.parser").find_all("form"):
                if (page_url.startswith("http://") and form.find("input", type="password")):
                    items.append(finding("Password form served over HTTP", "High",
                        "A password field is on an unencrypted page.", page_url,
                        "Serve the page and form over HTTPS.", "Transport", "High",
                        "<input type=password> inside a form"))
        for item in items:
            item.setdefault("category", "Content")
            item.setdefault("confidence", "Low")
            item.setdefault("evidence", item["detail"])
            item.setdefault("impact", "Needs manual verification.")
            key = (item["title"], item["detail"])
            entry = found.setdefault(key, {**item, "url": page_url, "method": "GET",
                                           "timestamp": now, "affected_urls": []})
            if page_url not in entry["affected_urls"]:
                entry["affected_urls"].append(page_url)

    order = ["Critical", "High", "Medium", "Low", "Info"]
    report = {
        "target": url,
        "generated_at": now,
        "pages_scanned": len(pages),
        "findings": sorted(found.values(), key=lambda f: order.index(f["severity"])),
        "note": "Passive indicators only. Findings are not proof of exploitable vulnerabilities.",
    }
    report["scan_id"] = save_scan(report)
    save_json(report)
    return report
