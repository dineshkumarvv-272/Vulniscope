# VulniScope

**Web Application Misconfiguration & Vulnerability Scanner**

VulniScope is a modular, Python-based Linux CLI security assessment tool designed to help security students, ethical hackers, penetration testers, and developers detect common web application misconfigurations, missing or weak HTTP security headers, server information disclosure, outdated component indicators, and publicly exposed sensitive paths.

> **Authorized Use Only:** VulniScope must only be run against systems you own or systems for which you have obtained explicit written authorization.

---

## Core Features

1. **HTTP Security Header Analysis (`scanner/headers.py`)**
   - Audits `Content-Security-Policy` (CSP), `Strict-Transport-Security` (HSTS), `X-Content-Type-Options`, `X-Frame-Options`, `X-XSS-Protection` (legacy behavior), `Referrer-Policy`, and `Permissions-Policy`.
   - Evaluates nuance (e.g., missing `X-Frame-Options` mitigated by CSP `frame-ancestors`, or plaintext HTTP where HSTS is ignored) and provides evidence, impact, and remediation for each header.
2. **Server Information Disclosure (`scanner/server_info.py`)**
   - Inspects `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Runtime`, `X-Version`, and `Via` banners.
   - Extracts structured `(software, version)` signatures and explains reconnaissance implications.
3. **Version & CVE Detection (`scanner/cve_detection.py`)**
   - Correlates disclosed software versions against a curated local CVE dataset (`data/cve_db.json`) and optionally queries the NVD CVE 2.0 API (can be disabled with `--no-nvd`).
   - Clearly labels results as **potential version-based indicators** rather than proof of exploitability, and handles missing versions or offline environments gracefully.
4. **Exposed Files & Directory Detection (`scanner/paths.py`)**
   - Probes a controlled wordlist (`wordlists/common_paths.txt` or a custom `--wordlist`) using safe `HEAD` requests (with stream-closed `GET` fallback on `405`/`501`) without downloading or exposing sensitive file contents.
   - Performs soft-404 baseline detection to suppress catch-all HTTP 200 false positives.
   - Enforces bounded concurrency (`1-10` threads), rate limiting, and strict target scope.
5. **Centralized Severity Classification (`utils/severity.py`)**
   - Standardizes findings across `Critical`, `High`, `Medium`, `Low`, and `Informational` levels with evidence-based rationale.
6. **Reporting System (`utils/report.py`)**
   - Generates unique, non-overwriting `.txt` and `.json` reports containing scan metadata, configuration, check totals, severity distribution, detailed findings, and remediation steps.

---

## Project Architecture

```text
VulniScope/
├── vulniscope.py                 # Linux CLI entrypoint & scan orchestrator
├── scanner/
│   ├── __init__.py
│   ├── http_client.py            # URL validation, scope check, rate limiter, safe HTTP client
│   ├── headers.py                # Module 1: HTTP security header analysis
│   ├── server_info.py            # Module 2: Server & technology disclosure detection
│   ├── cve_detection.py          # Module 3: Version & CVE correlation
│   └── paths.py                  # Module 4: Controlled wordlist path scanner
├── data/
│   └── cve_db.json               # Local curated CVE dataset
├── wordlists/
│   └── common_paths.txt          # Controlled common paths wordlist
├── utils/
│   ├── __init__.py
│   ├── output.py                 # Banner, colored terminal output, progress bar, summary
│   ├── severity.py               # Module 5: Centralized severity & Finding models
│   └── report.py                 # Module 6: Unique TXT & JSON report generators
├── reports/                      # Generated scan reports
├── tests/                        # Mocked pytest unit & integration test suite
├── requirements.txt
├── LICENSE
└── .gitignore
```

---

## Technology Stack

- **Language:** Python 3.10+
- **HTTP Client:** `requests`
- **Terminal Styling:** `colorama`
- **CLI Parsing:** `argparse` (stdlib)
- **Concurrency & Rate Limiting:** `concurrent.futures`, `threading` (stdlib)
- **Reporting:** `json` (stdlib) + plain text formatter
- **Testing:** `pytest` with `unittest.mock`

---

## Installation (Linux CLI)

```bash
git clone <your-repo-url>
cd VulniScope
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
chmod +x vulniscope.py
```

*(Also runs on Windows via `python vulniscope.py` inside a virtual environment.)*

---

## Usage

Run all modules against an authorized target:

```bash
python3 vulniscope.py -u https://example.com
```

Run directly as a Linux executable after `chmod +x vulniscope.py`:

```bash
./vulniscope.py -u https://example.com --all
```

Run selected modules with a custom wordlist, offline CVE mode, and custom output directory:

```bash
python3 vulniscope.py -u https://example.com --headers --server --cve --no-nvd -o ./reports
python3 vulniscope.py -u https://example.com --paths -w wordlists/common_paths.txt --rate-limit 3 --threads 4
```

### Command-Line Options

| Flag | Description | Default |
|---|---|---|
| `-u`, `--url` | Target URL (`http://` or `https://`) | Prompted in TTY if omitted |
| `--headers` | Run HTTP security header analysis | Enabled if `--all` or no module flags |
| `--server` | Run server information disclosure analysis | Enabled if `--all` or no module flags |
| `--cve` | Run version and CVE detection | Enabled if `--all` or no module flags |
| `--paths` | Run exposed files and directory detection | Enabled if `--all` or no module flags |
| `--all` | Run all scanning modules | Default when no specific module flag is set |
| `-o`, `--output` | Directory to save TXT and JSON reports | `./reports` |
| `-w`, `--wordlist` | Custom wordlist file for path detection | `wordlists/common_paths.txt` |
| `-t`, `--timeout` | HTTP request timeout in seconds | `10.0` |
| `--rate-limit` | Maximum HTTP requests per second | `5.0` |
| `--threads` | Concurrent workers for path checks (`1-10`) | `5` |
| `--no-nvd` | Disable online NVD API queries (local CVE DB only) | `False` |
| `--insecure` | Disable TLS verification (not recommended) | `False` (TLS verification ON) |
| `--no-report` | Skip writing TXT/JSON reports to disk | `False` |
| `--no-color` | Disable colored terminal output | `False` |
| `-h`, `--help` | Display help message and exit | — |
| `--version` | Display VulniScope version and exit | — |

---

## Sample Output

```text
__     __      _       _ ____
\ \   / /   _ | |_ __ (_) ___|  ___ ___  _ __   ___
 \ \ / / | | || | '_ \| \___ \ / __/ _ \| '_ \ / _ \
  \ V /| |_| || | | | | |___) | (_| (_) | |_) |  __/
   \_/  \__,_||_|_| |_|_|____/ \___\___/| .__/ \___|
                                        |_|

  VulniScope v1.0.0
  Web Application Misconfiguration & Vulnerability Scanner
  [!] Authorized Security Testing Only - Scan only targets you own or have explicit permission to assess.
------------------------------------------------------------------------
[*] Target validated : https://example.com/
[*] Enabled modules  : headers, server, cve, paths
[*] Fetching baseline HTTP response...
[+] Received HTTP 200 from https://example.com/

[1/4] Running HTTP Security Header Analysis...
  [MEDIUM] Missing Content-Security-Policy (CSP) Header
      Description : The HTTP response does not include a Content-Security-Policy header.
      Evidence    : Header 'Content-Security-Policy' was absent from the HTTP response.
      Impact      : Without CSP, browsers allow inline scripts and external resources by default, increasing the impact of XSS flaws.
      Remediation : Configure a Content-Security-Policy header restricting script, style, object, and frame sources. Avoid 'unsafe-inline', 'unsafe-eval', and wildcard '*' directives.
      Header      : Content-Security-Policy
      Current Value: Missing
...
========================================================================
  SCAN SUMMARY
========================================================================
  Target               : https://example.com/
  Scan duration        : 2.14s
  Total checks         : 54
  Total findings       : 12
  [CRITICAL]               : 0
  [HIGH]                   : 0
  [MEDIUM]                 : 3
  [LOW]                    : 4
  [INFORMATIONAL]          : 5
  Report locations     :
    - reports/vulniscope_example.com_20261205_093500_a1b2c3.txt
    - reports/vulniscope_example.com_20261205_093500_a1b2c3.json
========================================================================
```

---

## Report Examples

Every scan generates uniquely named TXT and JSON reports in the output directory:

```json
{
  "tool": "VulniScope",
  "version": "1.0.0",
  "target_url": "https://example.com/",
  "scan_timestamp": "2026-12-05T09:35:00+00:00",
  "duration_seconds": 2.14,
  "summary": {
    "total_checks_performed": 54,
    "total_findings": 12,
    "severity_distribution": {
      "Critical": 0,
      "High": 0,
      "Medium": 3,
      "Low": 4,
      "Informational": 5
    }
  }
}
```

---

## Running Tests

Run the mocked unit and CLI integration test suite offline:

```bash
pytest tests -v
```

---

## Limitations

- **Passive Version Matching:** CVE matches are derived from disclosed HTTP headers (`Server`, `X-Powered-By`, etc.) and may not reflect vendor-backported patches (for example on Debian/Ubuntu/RHEL) or hidden configurations. Treat CVE findings as indicators requiring host-level verification.
- **No Active Exploitation:** VulniScope intentionally does not perform brute-force attacks, authentication bypass, payload injection, or response body dumping.
- **Scope Boundary:** Redirects pointing to external hosts outside the target hostname are intentionally not followed.

---

## Ethical Usage Policy

VulniScope is built strictly for educational purposes, defensive hardening, and authorized security assessments. Unauthorized scanning of third-party web applications or infrastructure without explicit consent may violate laws and terms of service. Users assume full responsibility for ensuring proper authorization prior to running any scan.

---

## Contribution Guidelines

1. Fork the repository and create a dedicated feature branch.
2. Follow PEP 8 style guidelines and keep scanning logic decoupled from output formatting.
3. Add or update unit tests using mocked HTTP responses (`unittest.mock`) — do not write tests that hit live external targets.
4. Ensure `pytest tests -v` passes before opening a pull request.

---

## License

Licensed under the [MIT License](LICENSE).
