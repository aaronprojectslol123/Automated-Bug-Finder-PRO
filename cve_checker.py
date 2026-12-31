import os
import time
import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_cache = {}


def _cvss(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            entry = metrics[key][0]
            data = entry.get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity") or entry.get("baseSeverity", "")
    return None, ""


def search_nvd(product, version, results_limit=8):
    if not product.strip() or not version.strip():
        raise ValueError("Enter both a product and version.")
    query = f"{product.strip()} {version.strip()}"
    limit = max(1, min(int(results_limit), 10))
    cached = _cache.get((query.lower(), limit))
    if cached and time.time() - cached[0] < 3600:
        return cached[1]
    key = os.environ.get("NVD_API_KEY")
    response = requests.get(NVD_URL, params={"keywordSearch": query, "resultsPerPage": limit},
                            headers={"apiKey": key} if key else {}, timeout=15)
    if response.status_code in (403, 429):
        raise RuntimeError("NVD refused the request (often the rate limit). Wait 30 seconds and retry.")
    response.raise_for_status()
    results = []
    for item in response.json().get("vulnerabilities", []):
        cve = item.get("cve", {})
        score, severity = _cvss(cve.get("metrics", {}))
        results.append({
            "id": cve.get("id", "Unknown"),
            "description": next((d.get("value", "") for d in cve.get("descriptions", [])
                                 if d.get("lang") == "en"), "")[:700],
            "score": score,
            "severity": severity,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
        })
    _cache[(query.lower(), limit)] = (time.time(), results)
    return results
