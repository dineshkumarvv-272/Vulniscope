#!/usr/bin/env python3
"""VulniScope - Web Application Misconfiguration & Vulnerability Scanner CLI."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root is on sys.path regardless of working directory.
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import colorama  # noqa: F401
    import requests  # noqa: F401
except ModuleNotFoundError as exc:
    venv_hint = PROJECT_ROOT / ".venv"
    print(
        f"Error: Missing required dependency '{exc.name}'.\n"
        f"Install dependencies with:\n"
        f"  pip install -r \"{PROJECT_ROOT / 'requirements.txt'}\"\n"
        f"Or run using the project virtual environment:\n"
        f"  \"{venv_hint / 'Scripts' / 'python.exe'}\" \"{PROJECT_ROOT / 'vulniscope.py'}\" (Windows)\n"
        f"  \"{venv_hint / 'bin' / 'python'}\" \"{PROJECT_ROOT / 'vulniscope.py'}\" (Linux)",
        file=sys.stderr,
    )
    sys.exit(1)

from scanner.cve_detection import DEFAULT_CVE_DB_PATH, detect_cves
from scanner.headers import analyze_headers
from scanner.http_client import (
    HttpClientError,
    HttpResponseData,
    SafeHttpClient,
    ScanCancelledError,
    URLValidationError,
    validate_url,
)
from scanner.paths import DEFAULT_WORDLIST_PATH, scan_paths
from scanner.server_info import DetectedTechnology, analyze_server_info, extract_technologies
from utils.output import VERSION, ConsoleOutput
from utils.report import build_report_data, save_reports
from utils.severity import Finding, ModuleResult


def build_parser() -> argparse.ArgumentParser:
    """Construct the VulniScope command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="vulniscope",
        description=(
            "VulniScope - Web Application Misconfiguration & Vulnerability Scanner. "
            "Use only against systems you own or have explicit written authorization to assess."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 vulniscope.py -u https://example.com\n"
            "  python3 vulniscope.py -u https://example.com --headers --server\n"
            "  python3 vulniscope.py -u https://example.com --all -w wordlists/common_paths.txt -o reports/\n"
        ),
    )

    parser.add_argument("-u", "--url", help="Target URL (http:// or https://)")
    parser.add_argument("--headers", action="store_true", help="Run HTTP security header analysis")
    parser.add_argument("--paths", action="store_true", help="Run exposed files and directory scan")
    parser.add_argument("--server", action="store_true", help="Run server information disclosure analysis")
    parser.add_argument("--cve", action="store_true", help="Run version and CVE detection")
    parser.add_argument("--all", action="store_true", help="Run all scanning modules (default)")

    parser.add_argument(
        "-o",
        "--output",
        default=str(PROJECT_ROOT / "reports"),
        help="Directory for generated TXT and JSON reports (default: ./reports)",
    )
    parser.add_argument(
        "-w",
        "--wordlist",
        default=str(DEFAULT_WORDLIST_PATH),
        help="Path to custom wordlist file for path detection",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP request timeout in seconds (default: 10.0)",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=5.0,
        help="Maximum HTTP requests per second (default: 5.0)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=5,
        help="Concurrent workers for path detection, 1-10 (default: 5)",
    )
    parser.add_argument(
        "--no-nvd",
        action="store_true",
        help="Disable online NVD API queries and use only the local CVE dataset",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification (not recommended; verification is enabled by default)",
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Do not write TXT/JSON report files to disk",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored terminal output",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"VulniScope v{VERSION}",
    )
    return parser


def resolve_selected_modules(args: argparse.Namespace) -> Dict[str, bool]:
    """Determine which scanner modules are enabled from CLI flags."""
    explicit = any([args.headers, args.paths, args.server, args.cve])
    if args.all or not explicit:
        return {"headers": True, "server": True, "cve": True, "paths": True}
    return {
        "headers": bool(args.headers),
        "server": bool(args.server),
        "cve": bool(args.cve),
        "paths": bool(args.paths),
    }


def run_scan(
    args: argparse.Namespace,
    console: Optional[ConsoleOutput] = None,
    client: Optional[SafeHttpClient] = None,
) -> int:
    """Execute the configured VulniScope scan workflow and return a process exit code."""
    out = console or ConsoleOutput(use_color=not args.no_color)
    out.print_banner()

    raw_url = args.url
    if not raw_url:
        if sys.stdin.isatty():
            try:
                raw_url = input("Enter Target URL (e.g., https://example.com): ").strip()
            except EOFError:
                raw_url = ""
        if not raw_url:
            out.error("Target URL is required. Provide one with -u / --url.")
            return 2

    try:
        target_url = validate_url(raw_url)
    except URLValidationError as exc:
        out.error(f"Invalid target URL: {exc}")
        return 2

    if args.timeout <= 0:
        out.error("Timeout must be greater than 0 seconds.")
        return 2
    if args.rate_limit < 0:
        out.error("Rate limit cannot be negative.")
        return 2
    if args.threads < 1 or args.threads > 10:
        out.error("Threads must be between 1 and 10.")
        return 2

    modules = resolve_selected_modules(args)
    verify_tls = not args.insecure
    if not verify_tls:
        out.warning("TLS certificate verification is DISABLED (--insecure).")

    cancel_event = client.cancel_event if client else threading.Event()

    def _sigint_handler(_signum: int, _frame: Any) -> None:
        if not cancel_event.is_set():
            out.warning("\nCancellation requested (SIGINT). Stopping active scan safely...")
            cancel_event.set()

    previous_handler = None
    if threading.current_thread() is threading.main_thread():
        previous_handler = signal.signal(signal.SIGINT, _sigint_handler)

    http_client = client or SafeHttpClient(
        timeout=args.timeout,
        verify_tls=verify_tls,
        rate_limit=args.rate_limit,
        cancel_event=cancel_event,
    )

    out.info(f"Target validated : {target_url}")
    out.info(
        "Enabled modules  : "
        + ", ".join(name for name, enabled in modules.items() if enabled)
    )

    start_time = time.monotonic()
    total_checks = 0
    all_findings: List[Finding] = []
    all_errors: List[str] = []
    cancelled = False

    enabled_steps = sum(1 for v in modules.values() if v)
    step_num = 0
    initial_response: Optional[HttpResponseData] = None
    detected_techs: List[DetectedTechnology] = []

    try:
        # Fetch base HTTP response once if headers, server info, or CVE modules are active.
        if modules["headers"] or modules["server"] or modules["cve"]:
            out.info("Fetching baseline HTTP response...")
            try:
                initial_response = http_client.request(
                    "GET", target_url, follow_same_scope_redirects=True, stream=True
                )
                out.success(
                    f"Received HTTP {initial_response.status_code} from {initial_response.final_url}"
                )
                if initial_response.scope_warning:
                    out.warning(initial_response.scope_warning)
                    all_errors.append(initial_response.scope_warning)
            except HttpClientError as exc:
                msg = f"Baseline HTTP request failed: {exc}"
                out.error(msg)
                all_errors.append(msg)

        if modules["headers"]:
            step_num += 1
            out.module_start(step_num, enabled_steps, "HTTP Security Header Analysis")
            if initial_response is None:
                err_msg = "Skipped header analysis because baseline HTTP response failed."
                out.warning(err_msg)
                all_errors.append(err_msg)
            else:
                res = analyze_headers(initial_response.headers, initial_response.final_url)
                total_checks += res.checks_performed
                all_findings.extend(res.findings)
                all_errors.extend(res.errors)
                out.print_module_results(res)

        if modules["server"]:
            step_num += 1
            out.module_start(step_num, enabled_steps, "Server Information Disclosure")
            if initial_response is None:
                err_msg = "Skipped server information analysis because baseline HTTP response failed."
                out.warning(err_msg)
                all_errors.append(err_msg)
            else:
                res = analyze_server_info(initial_response.headers)
                detected_techs = res.metadata.get("technologies", [])
                total_checks += res.checks_performed
                all_findings.extend(res.findings)
                all_errors.extend(res.errors)
                out.print_module_results(res)
        elif modules["cve"] and initial_response is not None:
            detected_techs = extract_technologies(initial_response.headers)

        if modules["cve"]:
            step_num += 1
            out.module_start(step_num, enabled_steps, "Version & CVE Detection")
            if initial_response is None:
                err_msg = "Skipped CVE detection because baseline HTTP response failed."
                out.warning(err_msg)
                all_errors.append(err_msg)
            else:
                res = detect_cves(
                    technologies=detected_techs,
                    cve_db_path=DEFAULT_CVE_DB_PATH,
                    use_nvd=not args.no_nvd,
                    timeout=args.timeout,
                    verify_tls=verify_tls,
                )
                total_checks += res.checks_performed
                all_findings.extend(res.findings)
                all_errors.extend(res.errors)
                out.print_module_results(res)

        if modules["paths"]:
            step_num += 1
            out.module_start(step_num, enabled_steps, "Exposed Files & Directory Detection")
            effective_base = initial_response.final_url if initial_response else target_url

            def _progress_cb(done: int, total: int) -> None:
                out.progress(done, total, label="Paths")

            res = scan_paths(
                client=http_client,
                base_url=effective_base,
                wordlist_path=args.wordlist,
                max_workers=args.threads,
                on_progress=_progress_cb,
            )
            total_checks += res.checks_performed
            all_findings.extend(res.findings)
            all_errors.extend(res.errors)
            out.print_module_results(res)

    except (ScanCancelledError, KeyboardInterrupt):
        cancelled = True
        cancel_event.set()
        out.warning("Scan cancelled by user. Generating summary with collected results.")
    finally:
        if previous_handler is not None and threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, previous_handler)

    duration = time.monotonic() - start_time

    report_paths: List[str] = []
    if not args.no_report:
        scan_config: Dict[str, Any] = {
            "modules": modules,
            "timeout_seconds": args.timeout,
            "rate_limit_rps": args.rate_limit,
            "threads": args.threads,
            "tls_verify": verify_tls,
            "wordlist": args.wordlist if modules["paths"] else None,
            "nvd_lookup_enabled": (not args.no_nvd) if modules["cve"] else False,
            "cancelled": cancelled,
        }
        report_data = build_report_data(
            version=VERSION,
            target_url=target_url,
            scan_config=scan_config,
            total_checks=total_checks,
            findings=all_findings,
            duration_seconds=duration,
            errors=all_errors,
        )
        try:
            written = save_reports(report_data, args.output, formats=("txt", "json"))
            report_paths = [str(p) for p in written]
        except OSError as exc:
            out.error(f"Failed to write reports to '{args.output}': {exc}")

    out.print_summary(
        target_url=target_url,
        duration_seconds=duration,
        total_checks=total_checks,
        findings=all_findings,
        report_paths=report_paths,
        cancelled=cancelled,
    )

    if cancelled:
        return 130
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
