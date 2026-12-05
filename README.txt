==============================================================================
VulniScope - Web Application Misconfiguration & Vulnerability Scanner
Step-by-Step Setup, Execution, and Scanning Guide
==============================================================================

IMPORTANT: AUTHORIZED USE ONLY
Only scan systems that you own or have explicit written authorization to test.

------------------------------------------------------------------------------
1. PREREQUISITES
------------------------------------------------------------------------------
- Python 3.10 or higher
- pip (Python package manager)
- Internet access only if you want online NVD CVE lookups (use --no-nvd offline)

------------------------------------------------------------------------------
2. STEP-BY-STEP SETUP PROCESS
------------------------------------------------------------------------------

A. LINUX / macOS SETUP (Recommended CLI Environment)
--------------------------------------------------
Step 1: Open a terminal and navigate to the VulniScope directory:
    cd /path/to/VulniScope

Step 2: Create a Python virtual environment:
    python3 -m venv .venv

Step 3: Activate the virtual environment:
    source .venv/bin/activate

Step 4: Install required packages (requests, colorama, pytest):
    pip install -r requirements.txt

Step 5: Make the main CLI script executable (optional):
    chmod +x vulniscope.py

Step 6: Verify installation:
    python3 vulniscope.py --version
    python3 vulniscope.py --help


B. WINDOWS (POWERSHELL) & VS CODE SETUP
---------------------------------------
Step 1: Open PowerShell and navigate to the VulniScope folder:
    cd d:\projects\Miniproject\VulniScope

Step 2: Create a virtual environment (if not already created):
    python -m venv .venv

Step 3: Activate the virtual environment:
    .\.venv\Scripts\Activate.ps1

    (If PowerShell blocks script execution, run directly with the venv python
     without activating: .\.venv\Scripts\python.exe vulniscope.py -u <URL>)

Step 4: Install required dependencies:
    pip install -r requirements.txt

Step 5: If running from VS Code:
    Press Ctrl+Shift+P -> "Python: Select Interpreter" ->
    Choose: VulniScope\.venv\Scripts\python.exe
    (Otherwise VS Code uses global Python and prints "Missing required
     dependency 'colorama' / 'requests'".)

------------------------------------------------------------------------------
3. HOW TO RUN A SCAN (PROCESS STEPS)
------------------------------------------------------------------------------

Step 1: Confirm target URL and authorization scope.
        Ensure the URL includes http:// or https:// (e.g., https://example.com).

Step 2: Run a full scan (all modules enabled by default):
    Linux:
        python3 vulniscope.py -u https://example.com
        # or if executable:
        ./vulniscope.py -u https://example.com --all

    Windows (using venv):
        .\.venv\Scripts\python.exe vulniscope.py -u https://example.com

Step 3: (Optional) Run specific modules only:
    - Security headers only:
        python3 vulniscope.py -u https://example.com --headers
    - Server disclosure + CVE check (offline local CVE DB only):
        python3 vulniscope.py -u https://example.com --server --cve --no-nvd
    - Exposed files & directories with custom wordlist and rate limit:
        python3 vulniscope.py -u https://example.com --paths -w wordlists/common_paths.txt --rate-limit 3 --threads 4

Step 4: Review terminal output during execution:
    - VulniScope validates the URL and fetches the baseline HTTP response.
    - Each enabled module runs sequentially:
        [1] HTTP Security Header Analysis
        [2] Server Information Disclosure
        [3] Version & CVE Detection
        [4] Exposed Files & Directory Detection (with live progress bar)
    - Press Ctrl+C at any time to safely cancel the scan and print a summary.

Step 5: Inspect the generated reports:
    - After scanning finishes, unique TXT and JSON reports are saved to:
        VulniScope/reports/vulniscope_<host>_<timestamp>_<id>.txt
        VulniScope/reports/vulniscope_<host>_<timestamp>_<id>.json
    - Use -o /path/to/dir to change the output directory, or --no-report
      to skip writing report files.

------------------------------------------------------------------------------
4. ALL COMMAND-LINE OPTIONS
------------------------------------------------------------------------------
  -u, --url          Target URL (http:// or https://)
  --headers          Run HTTP security header analysis
  --server           Run server information disclosure analysis
  --cve              Run version and CVE detection
  --paths            Run exposed files and directory scan
  --all              Run all scanning modules (default if no module selected)
  -o, --output       Output directory for TXT and JSON reports
  -w, --wordlist     Custom wordlist file for path detection
  -t, --timeout      Request timeout in seconds (default: 10.0)
  --rate-limit       Maximum HTTP requests per second (default: 5.0)
  --threads          Concurrent workers for path detection, 1-10 (default: 5)
  --no-nvd           Use local CVE database only (skip online NVD API)
  --insecure         Disable TLS verification (enabled by default)
  --no-report        Do not write TXT/JSON reports to disk
  --no-color         Disable colored terminal output
  --version          Display version and exit
  -h, --help         Display CLI help message

------------------------------------------------------------------------------
5. RUNNING UNIT & INTEGRATION TESTS (OFFLINE)
------------------------------------------------------------------------------
All tests use mocked HTTP responses and do not contact external websites.

Linux:
    source .venv/bin/activate
    pytest tests -v

Windows:
    .\.venv\Scripts\python.exe -m pytest tests -v

------------------------------------------------------------------------------
6. TROUBLESHOOTING
------------------------------------------------------------------------------
- "Missing required dependency 'colorama'" or "No module named 'requests'":
  You are running global Python instead of the .venv virtual environment.
  Either activate .venv / call .venv Python directly, or install globally:
    pip install -r requirements.txt

- SSL / TLS Certificate Errors:
  TLS certificate verification is enabled by default for security. Only use
  --insecure against trusted local lab/staging servers with self-signed certs.

- CVE Lookup Limitations:
  Version-based CVE matches are indicators only (not proof of exploitability).
  Always verify package patch levels and OS backports directly on the host.
==============================================================================
