import time
from urllib.parse import urljoin, urlsplit
import requests
from bs4 import BeautifulSoup

MAX_BYTES = 1_000_000


def origin(url):
    p = urlsplit(url)
    return p.scheme, (p.hostname or "").lower(), p.port or (443 if p.scheme == "https" else 80)


def fetch(session, url, timeout):
    """GET without auto-redirects, reading at most MAX_BYTES."""
    r = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
    body = b""
    for chunk in r.iter_content(65536):
        body += chunk
        if len(body) >= MAX_BYTES:
            break
    r._content = body[:MAX_BYTES]
    r.close()
    return r


def crawl(start_url, session=None, max_pages=10, timeout=8, delay=0.2, on_progress=None, others=None):
    """Same-origin crawl. Returns [(url, response)] for HTML pages.
    Redirects and non-HTML responses are appended to `others` so they are still checked."""
    session = session or requests.Session()
    scope = origin(start_url)
    queue, seen, pages = [start_url], {start_url}, []
    requests_left = max_pages * 3

    def add(candidate):
        candidate = candidate.split("#")[0]
        p = urlsplit(candidate)
        if p.scheme in ("http", "https") and origin(candidate) == scope and candidate not in seen:
            if not any(w in p.path.lower() for w in ("logout", "signout", "delete")):
                seen.add(candidate)
                queue.append(candidate)

    while queue and len(pages) < max_pages and requests_left:
        url = queue.pop(0)
        requests_left -= 1
        try:
            response = fetch(session, url, timeout)
        except (requests.RequestException, ValueError):
            continue
        time.sleep(delay)
        is_html = "text/html" in response.headers.get("Content-Type", "").lower()
        if response.is_redirect or not is_html:
            if response.is_redirect:
                add(urljoin(url, response.headers["Location"]))
            if others is not None:
                others.append((url, response))
            continue
        pages.append((url, response))
        if on_progress:
            on_progress(len(pages), max_pages, url)
        for tag in BeautifulSoup(response.text, "html.parser").find_all("a", href=True):
            try:
                add(urljoin(url, tag["href"].strip()))
            except ValueError:
                pass
    return pages
