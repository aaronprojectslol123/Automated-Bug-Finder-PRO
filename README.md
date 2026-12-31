# 🛡️ Automated Bug Finder 2.0 PRO

<p align="center">
  **A Python-based Passive Web Security Assessment Tool**
  
  GUI • CLI • CVE Intelligence • Scan History • Reports
</p>

---

## 📌 Overview

Automated Bug Finder 2.0 PRO is an educational web security assessment application developed in Python.

It provides a desktop dashboard and command-line interface to identify common web security misconfigurations, review findings, maintain scan history and generate security reports.

**Built for authorized security testing and cybersecurity education.**

## ✨ Key Features

| Module | Capabilities |
|---|---|
| Web Scanner | Passive website security assessment |
| Vulnerability Detection | HTTP headers, cookies and security indicators |
| CVE Intelligence | NVD vulnerability database lookup |
| Desktop GUI | Interactive security dashboard |
| CLI | Command-line scanning and management |
| Scan History | Store and compare previous scans |
| Reporting | Export HTML, PDF and JSON reports |
| Templates | Configurable security checks |

## 🖥️ Application Screenshots

### Dashboard
![Dashboard](screenshots/overview.png)

### Scan Management
![New Scan](screenshots/new_scan.png)

### Security Findings
![Findings](screenshots/findings.png)

### CVE Intelligence
![CVE Intelligence](screenshots/cve_intelligence.png)

### Scan History
![History](screenshots/history.png)

### Security Reports
![Reports](screenshots/reports.png)

## 🔍 Security Checks

The scanner checks for:

- Missing HTTP security headers
- Insecure cookie attributes
- Server information disclosure
- HTML security indicators
- Database error message indicators
- Same-host website links
- Optional product and version-based CVE lookups

**Note:** Findings are indicators, not confirmed vulnerabilities. Manual verification is required.

## ⚙️ Installation

### System Requirements

- Python 3.13
- Windows or Kali Linux
- Internet connection for CVE lookups
- Python Tkinter for the desktop interface

### Windows Setup

**1. Clone the repository**

```powershell
git clone https://github.com/aaronprojectslol123/Automated-Bug-Finder-PRO.git
cd Automated-Bug-Finder-PRO
```

**2. Create a virtual environment**

```powershell
py -3.13 -m venv .venv
.venv\Scripts\activate
```

**3. Install dependencies**

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

**4. Launch the application**

```powershell
python main.py
```

### Kali Linux Setup

**1. Install prerequisites**

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip python3-tk
```

**2. Clone the repository**

```bash
git clone https://github.com/aaronprojectslol123/Automated-Bug-Finder-PRO.git
cd Automated-Bug-Finder-PRO
```

**3. Configure the environment**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**4. Launch**

```bash
python main.py
```

## 💻 Command Line Interface

The project also supports command-line operations.

**Display available commands**

```bash
python cli.py --help
```

**Start a passive scan**

```bash
python cli.py scan --url http://127.0.0.1:8000
```

**View scan history**

```bash
python cli.py history
```

**Generate reports**

```bash
python cli.py report --format html
python cli.py report --format pdf
python cli.py report --format json
```

**Compare previous scans**

```bash
python cli.py compare 1 2
```

## 🧪 Testing

Start a local HTTP server:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

Run the scanner against:

```text
http://127.0.0.1:8000
```

Run unit tests:

```bash
python -m unittest discover -s tests -v
```

## 🏗️ Project Structure

```text
Automated-Bug-Finder-PRO/
│
├── main.py
├── gui.py
├── cli.py
│
├── scanner.py
├── crawler.py
├── detectors.py
├── cve_checker.py
│
├── dashboard.py
├── history.py
├── reporting.py
├── template_engine.py
│
├── templates/
│   └── checks.json
│
├── tests/
│   └── test_app.py
│
├── screenshots/
│
├── sample_reports/
│
├── reports/
│
├── requirements.txt
├── .gitignore
└── README.md
```

## 🔐 Ethical Use & Disclaimer

This project is intended for educational purposes and authorized security assessments.

It does not perform:
- Exploitation of vulnerabilities
- Brute-force authentication
- Authentication bypass
- Attack payload injection
- Unauthorized security testing

Only scan systems you own or have explicit permission to assess.

## 👨‍💻 Developer

**Aaron Salvi**

Project: Automated Bug Finder 2.0 PRO

GitHub: [aaronprojectslol123](https://github.com/aaronprojectslol123)

Repository: [Automated-Bug-Finder-PRO](https://github.com/aaronprojectslol123/Automated-Bug-Finder-PRO)

---

<p align="center">

**AUTOMATED BUG FINDER 2.0 PRO**

*Discover • Analyze • Secure*

</p>
