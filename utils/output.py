"""Terminal formatting, banner, progress display, and summary output for VulniScope."""

from __future__ import annotations

import sys
from typing import Dict, Iterable, List, Optional

from colorama import Fore, Style, init

from utils.severity import Finding, ModuleResult, Severity, count_by_severity, sort_findings

VERSION = "1.0.0"

BANNER = r"""
__     __      _       _ ____
\ \   / /   _ | |_ __ (_) ___|  ___ ___  _ __   ___
 \ \ / / | | || | '_ \| \___ \ / __/ _ \| '_ \ / _ \
  \ V /| |_| || | | | | |___) | (_| (_) | |_) |  __/
   \_/  \__,_||_|_| |_|_|____/ \___\___/| .__/ \___|
                                        |_|
"""


class ConsoleOutput:
    """Manages colored CLI output, progress indicators, and scan summaries."""

    def __init__(self, use_color: bool = True) -> None:
        self.use_color = use_color
        init(autoreset=True, strip=not use_color)

    def _c(self, color: str, text: str) -> str:
        if not self.use_color:
            return text
        return f"{color}{text}{Style.RESET_ALL}"

    def severity_badge(self, severity: Severity) -> str:
        """Return a color-coded badge string for a given Severity."""
        colors = {
            Severity.CRITICAL: Fore.RED + Style.BRIGHT,
            Severity.HIGH: Fore.LIGHTRED_EX + Style.BRIGHT,
            Severity.MEDIUM: Fore.YELLOW + Style.BRIGHT,
            Severity.LOW: Fore.CYAN,
            Severity.INFORMATIONAL: Fore.BLUE + Style.BRIGHT,
        }
        return self._c(colors[severity], f"[{severity.value.upper()}]")

    def print_banner(self) -> None:
        """Display the VulniScope ASCII banner and authorized-use notice."""
        print(self._c(Fore.CYAN + Style.BRIGHT, BANNER))
        print(self._c(Fore.WHITE + Style.BRIGHT, f"  VulniScope v{VERSION}"))
        print(
            self._c(
                Fore.CYAN,
                "  Web Application Misconfiguration & Vulnerability Scanner",
            )
        )
        print(
            self._c(
                Fore.YELLOW,
                "  [!] Authorized Security Testing Only - Scan only targets you own or have explicit permission to assess.",
            )
        )
        print("-" * 72)

    def info(self, message: str) -> None:
        """Print an informational status line."""
        print(f"{self._c(Fore.CYAN, '[*]')} {message}")

    def success(self, message: str) -> None:
        """Print a success status line."""
        print(f"{self._c(Fore.GREEN + Style.BRIGHT, '[+]')} {message}")

    def warning(self, message: str) -> None:
        """Print a warning message."""
        print(f"{self._c(Fore.YELLOW, '[!]')} {message}", file=sys.stderr)

    def error(self, message: str) -> None:
        """Print an error message."""
        print(f"{self._c(Fore.RED + Style.BRIGHT, '[-] ERROR:')} {message}", file=sys.stderr)

    def module_start(self, step: int, total_steps: int, module_name: str) -> None:
        """Announce the start of a scanning module."""
        prefix = self._c(Fore.MAGENTA + Style.BRIGHT, f"[{step}/{total_steps}]")
        print(f"\n{prefix} Running {self._c(Fore.WHITE + Style.BRIGHT, module_name)}...")

    def progress(self, current: int, total: int, label: str = "Progress") -> None:
        """Render an in-place progress bar for multi-item operations."""
        if total <= 0:
            return
        ratio = min(max(current / total, 0.0), 1.0)
        bar_width = 28
        filled = int(bar_width * ratio)
        bar = "#" * filled + "-" * (bar_width - filled)
        pct = int(ratio * 100)
        line = f"\r    {label}: [{bar}] {current}/{total} ({pct}%)"
        sys.stdout.write(self._c(Fore.CYAN, line) if self.use_color else line)
        sys.stdout.flush()
        if current >= total:
            sys.stdout.write("\n")
            sys.stdout.flush()

    def print_module_results(self, result: ModuleResult) -> None:
        """Print organized findings and errors for a single module."""
        if result.errors:
            for err in result.errors:
                self.warning(f"{result.module_name}: {err}")

        if not result.findings:
            self.info(
                f"{result.module_name}: {result.checks_performed} check(s) completed, no findings reported."
            )
            return

        sorted_items = sort_findings(result.findings)
        for finding in sorted_items:
            badge = self.severity_badge(finding.severity)
            print(f"  {badge} {self._c(Fore.WHITE + Style.BRIGHT, finding.title)}")
            print(f"      Description : {finding.description}")
            print(f"      Evidence    : {finding.evidence}")
            print(f"      Impact      : {finding.impact}")
            print(f"      Remediation : {finding.remediation}")
            if finding.metadata:
                self._print_extra_metadata(finding)

    def _print_extra_metadata(self, finding: Finding) -> None:
        """Display selected concise metadata fields for a finding."""
        interesting_keys = [
            ("header", "Header"),
            ("current_value", "Current Value"),
            ("expected_behavior", "Expected"),
            ("path", "Path"),
            ("status_code", "HTTP Status"),
            ("content_type", "Content-Type"),
            ("content_length", "Content-Length"),
            ("accessibility", "Accessibility"),
            ("software", "Software"),
            ("version", "Detected Version"),
            ("cve_id", "CVE"),
            ("cvss_score", "CVSS Score"),
            ("match_confidence", "Match Status"),
            ("reference_url", "Reference"),
        ]
        for key, label in interesting_keys:
            if key in finding.metadata and finding.metadata[key] is not None:
                print(f"      {label:<12}: {finding.metadata[key]}")

    def print_summary(
        self,
        target_url: str,
        duration_seconds: float,
        total_checks: int,
        findings: Iterable[Finding],
        report_paths: Optional[List[str]] = None,
        cancelled: bool = False,
    ) -> None:
        """Print the final formatted scan summary."""
        finding_list = list(findings)
        counts: Dict[str, int] = count_by_severity(finding_list)

        print("\n" + "=" * 72)
        header_text = "SCAN SUMMARY (CANCELLED)" if cancelled else "SCAN SUMMARY"
        print(self._c(Fore.CYAN + Style.BRIGHT, f"  {header_text}"))
        print("=" * 72)
        print(f"  Target               : {target_url}")
        print(f"  Scan duration        : {duration_seconds:.2f}s")
        print(f"  Total checks         : {total_checks}")
        print(f"  Total findings       : {len(finding_list)}")
        print(f"  {self.severity_badge(Severity.CRITICAL):<24} : {counts[Severity.CRITICAL.value]}")
        print(f"  {self.severity_badge(Severity.HIGH):<24} : {counts[Severity.HIGH.value]}")
        print(f"  {self.severity_badge(Severity.MEDIUM):<24} : {counts[Severity.MEDIUM.value]}")
        print(f"  {self.severity_badge(Severity.LOW):<24} : {counts[Severity.LOW.value]}")
        print(
            f"  {self.severity_badge(Severity.INFORMATIONAL):<24} : {counts[Severity.INFORMATIONAL.value]}"
        )
        if report_paths:
            print("  Report locations     :")
            for path in report_paths:
                print(f"    - {self._c(Fore.GREEN, path)}")
        print("=" * 72)
