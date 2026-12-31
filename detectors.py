import re

SECURITY_HEADERS = {
    "Strict-Transport-Security": ("Medium", "Browsers may connect over plain HTTP."),
    "Content-Security-Policy": ("Medium", "Content injection has a larger impact."),
    "X-Content-Type-Options": ("Low", "Browsers may MIME-sniff responses."),
    "X-Frame-Options": ("Low", "The page may be framed (clickjacking)."),
    "Referrer-Policy": ("Info", "Referrer data follows browser defaults."),
}

DB_ERROR_PATTERNS = [
    r"you have an error in your sql syntax", r"warning:\s*mysqli?_\w+",
    r"unclosed quotation mark after", r"\bORA-\d{5}\b", r"sqlite3\.\w*Error|SQLITE_ERROR",
    r"pg_query\(\)|PostgreSQL query failed", r"syntax error at or near",
]


def finding(title, severity, detail, url, recommendation, category="Content",
            confidence="Low", evidence=None, impact="Needs manual verification."):
    return {"title": title, "severity": severity, "detail": detail, "url": url,
            "recommendation": recommendation, "category": category,
            "confidence": confidence, "evidence": evidence or detail, "impact": impact}


def check_response(response):
    findings = []
    headers, url = response.headers, response.url
    csp = headers.get("Content-Security-Policy", "").lower()
    is_html = "text/html" in headers.get("Content-Type", "").lower()

    for header, (severity, impact) in SECURITY_HEADERS.items():
        if header in headers or not is_html or response.is_redirect:
            continue
        if header == "Strict-Transport-Security" and not url.startswith("https://"):
            continue
        if header == "X-Frame-Options" and "frame-ancestors" in csp:
            continue
        findings.append(finding(f"Missing {header}", severity, f"{header} was not present.", url,
            f"Configure {header} appropriately.", "Security headers", "High",
            f"Response headers lack {header}", impact))

    if url.startswith("http://"):
        findings.append(finding("Unencrypted HTTP", "Medium", "The response was served without TLS.",
            url, "Use HTTPS (not needed for a local lab).", "Transport", "High",
            impact="Traffic can be read or changed in transit."))

    server = headers.get("Server", "")
    if re.search(r"\d", server):
        findings.append(finding("Server version disclosed", "Info",
            f"Server header: {server[:160]}", url, "Remove version details.",
            "Information disclosure", "High"))

    for cookie in response.cookies:
        rest = {str(k).lower() for k in (getattr(cookie, "_rest", {}) or {})}
        missing = [name for name, ok in (("Secure", cookie.secure), ("HttpOnly", "httponly" in rest),
                                         ("SameSite", "samesite" in rest)) if not ok]
        if missing:
            findings.append(finding("Cookie attributes need review", "Low",
                f"Cookie '{cookie.name}' is missing: {', '.join(missing)}.", url,
                "Set Secure, HttpOnly and SameSite where applicable.", "Cookies", "High",
                impact="The cookie may be exposed to theft or cross-site requests."))

    html = response.text[:1_000_000]
    for title, severity, pattern in (
            ("Inline event-handler indicator", "Info", r"<[^>]+\son[a-z]+\s*="),
            ("javascript: URL indicator", "Info", r"href\s*=\s*['\"]?\s*javascript:")):
        match = re.search(pattern, html, re.I)
        if match:
            findings.append(finding(title, severity, f"{title} found in the HTML.", url,
                "Prefer external scripts and a Content Security Policy.",
                evidence=match.group(0)[-120:]))

    for pattern in DB_ERROR_PATTERNS:
        match = re.search(pattern, html, re.I)
        if match:
            findings.append(finding("Possible database error disclosure", "Medium",
                "The response contains text resembling a database error.", url,
                "Log errors privately and show generic messages.", "Information disclosure",
                "Medium", match.group(0), "May reveal database details."))
            break
    return findings
