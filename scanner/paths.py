"""Module 4: Exposed Files and Directory Detection (Controlled Wordlist Scanner)."""

from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, List, Optional, Tuple
from urllib.parse import urljoin

from scanner.http_client import HttpClientError, HttpResponseData, SafeHttpClient, ScanCancelledError
from utils.severity import Finding, ModuleResult, Severity

MODULE_NAME = "Exposed Files & Directory Detection"
DEFAULT_WORDLIST_PATH = Path(__file__).resolve().parent.parent / "wordlists" / "common_paths.txt"

CRITICAL_EXPOSURE_PATHS = {
    "/.git/",
    "/.git/head",
    "/.git/config",
    "/.svn/",
    "/.env",
    "/.env.bak",
    "/.htpasswd",
    "/database.sql",
    "/dump.sql",
    "/db.sqlite3",
    "/backup.zip",
    "/backup.tar.gz",
    "/config.php.bak",
    "/wp-config.php.bak",
}

HIGH_EXPOSURE_PATHS = {
    "/phpinfo.php",
    "/server-status",
    "/server-info",
    "/error.log",
    "/debug.log",
    "/config.php",
    "/backup/",
    "/backups/",
    "/.htaccess",
}

INFORMATIONAL_PUBLIC_PATHS = {
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
}


class WordlistError(Exception):
    """Raised when a wordlist file cannot be loaded or contains no valid entries."""


def load_wordlist(wordlist_path: Path | str) -> List[str]:
    """Load and normalize relative paths from a wordlist file."""
    path = Path(wordlist_path)
    if not path.exists() or not path.is_file():
        raise WordlistError(f"Wordlist file not found: {path}")

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise WordlistError(f"Unable to read wordlist file {path}: {exc}") from exc

    entries: List[str] = []
    seen: set[str] = set()
    for raw in lines:
        cleaned = raw.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        if not cleaned.startswith("/"):
            cleaned = "/" + cleaned
        if cleaned not in seen:
            seen.add(cleaned)
            entries.append(cleaned)

    if not entries:
        raise WordlistError(f"Wordlist file '{path}' contains no usable path entries.")
    return entries


def _probe_path(client: SafeHttpClient, base_url: str, rel_path: str) -> HttpResponseData:
    """Safely probe a path using HEAD with a stream-closed GET fallback (no body read)."""
    target = urljoin(base_url.rstrip("/") + "/", rel_path.lstrip("/"))
    resp = client.request("HEAD", target, follow_same_scope_redirects=False, stream=True)
    if resp.status_code in (405, 501):
        resp = client.request("GET", target, follow_same_scope_redirects=False, stream=True)
    return resp


def _detect_soft_404_baseline(client: SafeHttpClient, base_url: str) -> Optional[Tuple[int, Optional[int]]]:
    """Check whether a guaranteed nonexistent path returns HTTP 200 (catch-all / SPA fallback)."""
    random_path = f"/vulniscope-nonexistent-{uuid.uuid4().hex[:12]}"
    try:
        baseline = _probe_path(client, base_url, random_path)
    except (HttpClientError, ScanCancelledError):
        return None

    if baseline.status_code == 200:
        length_header = baseline.headers.get("Content-Length") or baseline.headers.get("content-length")
        length_val = int(length_header) if length_header and length_header.isdigit() else None
        return (200, length_val)
    return None


def _is_soft_404(resp: HttpResponseData, baseline: Optional[Tuple[int, Optional[int]]]) -> bool:
    if not baseline or resp.status_code != 200:
        return False
    _, base_len = baseline
    if base_len is None:
        return True
    length_header = resp.headers.get("Content-Length") or resp.headers.get("content-length")
    if not length_header or not length_header.isdigit():
        return True
    resp_len = int(length_header)
    return abs(resp_len - base_len) <= 64


def _classify_path_finding(rel_path: str, resp: HttpResponseData) -> Optional[Finding]:
    """Convert an HTTP probe result into a structured Finding when notable."""
    status = resp.status_code
    lowered_path = rel_path.lower()
    content_type = resp.headers.get("Content-Type") or resp.headers.get("content-type") or "Unknown"
    content_length = resp.headers.get("Content-Length") or resp.headers.get("content-length") or "Unknown"

    if status in (200, 206):
        accessibility = f"Publicly Accessible (HTTP {status})"
        if lowered_path in INFORMATIONAL_PUBLIC_PATHS:
            return Finding(
                module=MODULE_NAME,
                title=f"Standard Metadata Resource Accessible: {rel_path}",
                severity=Severity.INFORMATIONAL,
                severity_reason="Standard public discovery/security metadata file returned HTTP 200.",
                description=f"The path '{rel_path}' is publicly accessible.",
                evidence=f"HEAD/GET {resp.final_url} -> HTTP {status} (Content-Type: {content_type}, Content-Length: {content_length})",
                impact="Standard public file; however, robots.txt may list internal paths worth reviewing manually.",
                remediation="Review contents to ensure sensitive internal routes are not inadvertently listed.",
                metadata={
                    "path": rel_path,
                    "status_code": status,
                    "content_type": content_type,
                    "content_length": content_length,
                    "accessibility": accessibility,
                },
            )

        if lowered_path in CRITICAL_EXPOSURE_PATHS:
            return Finding(
                module=MODULE_NAME,
                title=f"Critical Sensitive Resource Exposed: {rel_path}",
                severity=Severity.CRITICAL,
                severity_reason="Sensitive source control, environment, credential, or database backup path returned HTTP 200.",
                description=f"Potentially sensitive file or directory '{rel_path}' appears publicly accessible.",
                evidence=f"HEAD/GET {resp.final_url} -> HTTP {status} (Content-Type: {content_type}, Content-Length: {content_length})",
                impact="Public access to source repositories, secrets, or database backups can lead to full application or data compromise.",
                remediation=f"Immediately remove '{rel_path}' from the web root or block public access at the web server/reverse proxy.",
                metadata={
                    "path": rel_path,
                    "status_code": status,
                    "content_type": content_type,
                    "content_length": content_length,
                    "accessibility": accessibility,
                },
            )

        if lowered_path in HIGH_EXPOSURE_PATHS:
            return Finding(
                module=MODULE_NAME,
                title=f"Sensitive Administrative or Diagnostic Resource Exposed: {rel_path}",
                severity=Severity.HIGH,
                severity_reason="Diagnostic, log, backup directory, or server status path returned HTTP 200.",
                description=f"Potentially sensitive resource '{rel_path}' is publicly accessible.",
                evidence=f"HEAD/GET {resp.final_url} -> HTTP {status} (Content-Type: {content_type}, Content-Length: {content_length})",
                impact="Exposes internal configuration, runtime diagnostics, logs, or backup listings that aid attackers.",
                remediation=f"Restrict access to '{rel_path}' to authorized internal networks or disable the endpoint in production.",
                metadata={
                    "path": rel_path,
                    "status_code": status,
                    "content_type": content_type,
                    "content_length": content_length,
                    "accessibility": accessibility,
                },
            )

        if lowered_path in ("/admin/", "/administrator/", "/uploads/", "/logs/", "/swagger.json", "/openapi.json", "/api-docs/", "/graphql", "/package.json", "/composer.json"):
            return Finding(
                module=MODULE_NAME,
                title=f"Accessible Application Endpoint / Manifest: {rel_path}",
                severity=Severity.MEDIUM,
                severity_reason="Administrative panel, directory, API schema, or dependency manifest returned HTTP 200.",
                description=f"Endpoint or file '{rel_path}' is publicly reachable.",
                evidence=f"HEAD/GET {resp.final_url} -> HTTP {status} (Content-Type: {content_type}, Content-Length: {content_length})",
                impact="May expose administrative interfaces, directory contents, API surface, or dependency details.",
                remediation=f"Confirm whether '{rel_path}' is intended to be public; restrict administrative or manifest files.",
                metadata={
                    "path": rel_path,
                    "status_code": status,
                    "content_type": content_type,
                    "content_length": content_length,
                    "accessibility": accessibility,
                },
            )

        return Finding(
            module=MODULE_NAME,
            title=f"Accessible Path Discovered: {rel_path}",
            severity=Severity.LOW,
            severity_reason="Endpoint returned HTTP 200; review whether public access is intentional.",
            description=f"Path '{rel_path}' is publicly accessible.",
            evidence=f"HEAD/GET {resp.final_url} -> HTTP {status} (Content-Type: {content_type}, Content-Length: {content_length})",
            impact="Increases exposed application surface if not intentionally public.",
            remediation=f"Verify access controls and necessity of exposing '{rel_path}'.",
            metadata={
                "path": rel_path,
                "status_code": status,
                "content_type": content_type,
                "content_length": content_length,
                "accessibility": accessibility,
            },
        )

    if status in (401, 403):
        return Finding(
            module=MODULE_NAME,
            title=f"Protected Resource Identified ({status}): {rel_path}",
            severity=Severity.INFORMATIONAL,
            severity_reason=f"Server responded with HTTP {status}, indicating the path exists or is explicitly access-controlled.",
            description=f"Path '{rel_path}' returned HTTP {status} (access restricted).",
            evidence=f"HEAD/GET {resp.final_url} -> HTTP {status} (Content-Type: {content_type}, Content-Length: {content_length})",
            impact="Access is currently restricted; confirms resource presence or server-wide ACL enforcement.",
            remediation=f"Ensure '{rel_path}' remains blocked across all HTTP methods and reverse proxy routes.",
            metadata={
                "path": rel_path,
                "status_code": status,
                "content_type": content_type,
                "content_length": content_length,
                "accessibility": f"Restricted / Protected (HTTP {status})",
            },
        )

    if status in (301, 302, 307, 308):
        location = resp.headers.get("Location") or resp.headers.get("location") or "Unknown"
        return Finding(
            module=MODULE_NAME,
            title=f"Redirecting Resource ({status}): {rel_path}",
            severity=Severity.INFORMATIONAL,
            severity_reason=f"Path returned HTTP {status} redirect without exposing content directly.",
            description=f"Path '{rel_path}' redirects to '{location}'.",
            evidence=f"HEAD/GET {resp.final_url} -> HTTP {status} Location: {location}",
            impact="Redirect target may point to an authentication gate or canonical route.",
            remediation="Confirm redirect behavior is intentional and does not leak sensitive path names.",
            metadata={
                "path": rel_path,
                "status_code": status,
                "content_type": content_type,
                "content_length": content_length,
                "accessibility": f"Redirect (HTTP {status} -> {location})",
            },
        )

    return None


def scan_paths(
    client: SafeHttpClient,
    base_url: str,
    wordlist_path: Path | str = DEFAULT_WORDLIST_PATH,
    max_workers: int = 5,
    on_progress: Optional[Callable[[int, int], None]] = None,
) -> ModuleResult:
    """Scan controlled wordlist paths safely without reading or storing response bodies."""
    try:
        paths = load_wordlist(wordlist_path)
    except WordlistError as exc:
        return ModuleResult(
            module_name=MODULE_NAME,
            checks_performed=0,
            findings=[],
            errors=[str(exc)],
        )

    bounded_workers = max(1, min(max_workers, 10))
    baseline = _detect_soft_404_baseline(client, base_url)
    soft_404_detected = baseline is not None

    findings: List[Finding] = []
    errors: List[str] = []
    completed = 0
    total = len(paths)
    lock = threading.Lock()

    if soft_404_detected:
        errors.append(
            "Target returned HTTP 200 for a random nonexistent probe (soft-404 / catch-all). "
            "Matching baseline 200 responses will be suppressed to avoid false positives."
        )

    def _worker(rel_path: str) -> Tuple[Optional[Finding], Optional[str]]:
        try:
            resp = _probe_path(client, base_url, rel_path)
            if _is_soft_404(resp, baseline):
                return (None, None)
            return (_classify_path_finding(rel_path, resp), None)
        except ScanCancelledError:
            raise
        except HttpClientError as exc:
            return (None, f"Path '{rel_path}': {exc}")

    with ThreadPoolExecutor(max_workers=bounded_workers) as executor:
        future_map = {executor.submit(_worker, p): p for p in paths}
        for future in as_completed(future_map):
            if client.cancel_event.is_set():
                for pending in future_map:
                    pending.cancel()
                raise ScanCancelledError("Scan cancelled by user.")

            finding, err = future.result()
            with lock:
                completed += 1
                if finding is not None:
                    findings.append(finding)
                if err is not None:
                    errors.append(err)
                if on_progress:
                    on_progress(completed, total)

    return ModuleResult(
        module_name=MODULE_NAME,
        checks_performed=completed,
        findings=findings,
        errors=errors,
        metadata={"wordlist": str(wordlist_path), "soft_404_detected": soft_404_detected},
    )
