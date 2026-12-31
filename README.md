# Automated Bug Finder

An educational, passive web security review tool for systems you own or have explicit permission to assess.

## What it checks
- Common HTTP security headers
- Cookie security attributes (Secure, HttpOnly, SameSite)
- Server header disclosure
- HTML indicators such as inline event handlers and `javascript:` links
- Common database error messages (indicator only; not proof of SQL injection)
- Same-host links, with a conservative page limit
- Optional CVE lookup using a manually entered product and version (does not fingerprint the target)

## What it does not do
This tool does not exploit vulnerabilities, send attack payloads, brute-force logins, bypass authentication, fuzz forms, or test third-party systems without permission. Findings are indicators and require manual verification.

## Kali Linux setup
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip python3-tk
cd ~/Downloads
unzip automated_bug_finder_kali.zip
cd automated_bug_finder_kali
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

If the GUI does not open, check that you are using Kali's desktop session and that `python3-tk` installed successfully.

## Windows setup
```powershell
py -3.13 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

## Safe local test
You can test basic connectivity against a local server:
```bash
python3 -m http.server 8000 --bind 127.0.0.1
```
Then enter `http://127.0.0.1:8000` in the scanner.

Only scan a website or application you own or have explicit permission to test.

## Version 2.0: command line
```bash
python cli.py --help
python cli.py scan --url http://127.0.0.1:8000 --mode passive
python cli.py history
python cli.py report --format html      # or pdf, json; --id N for an older scan
python cli.py compare 1 2
python -m unittest discover -s tests -v
```
Run these inside the virtual environment (Python 3.13). The crawler stays on the same scheme, host and port,
waits between requests and skips logout/delete links. Scans are stored in `reports/history.db`.

## Architecture
`gui.py` / `cli.py` -> `scanner.py` -> `crawler.py`, `detectors.py`, `template_engine.py` -> `history.py`, `reporting.py`

## Desktop dashboard
Run `python main.py`: Overview, New Scan, Findings, CVE Intelligence, History, Reports.
Set the optional `NVD_API_KEY` environment variable for a higher NVD rate limit.
Examples are in `screenshots/` and `sample_reports/` (from a local test site).
