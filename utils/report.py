"""TXT and JSON report generation for VulniScope."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple
from urllib.parse import urlparse

from utils.severity import Finding, Severity, count_by_severity, sort_findings


def _sanitize_host(target_url: str) -> str:
    """Create a filesystem-safe host label from a target URL."""
    parsed = urlparse(target_url)
    host = parsed.netloc or parsed.path or "target"
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", host).strip("_")
    return sanitized or "target"


def build_report_data(
    version: str,
    target_url: str,
    scan_config: Dict[str, Any],
    total_checks: int,
    findings: Iterable[Finding],
    duration_seconds: float,
    errors: List[str] | None = None,
    timestamp: datetime | None = None,
) -> Dict[str, Any]:
    """Assemble the structured report dictionary used by both TXT and JSON exporters."""
    scan_time = timestamp or datetime.now(timezone.utc)
    ordered_findings = sort_findings(findings)
    severity_distribution = count_by_severity(ordered_findings)

    return {
        "tool": "VulniScope",
        "version": version,
        "target_url": target_url,
        "scan_timestamp": scan_time.isoformat(),
        "duration_seconds": round(duration_seconds, 3),
        "scan_configuration": scan_config,
        "summary": {
            "total_checks_performed": total_checks,
            "total_findings": len(ordered_findings),
            "severity_distribution": severity_distribution,
        },
        "errors": errors or [],
        "findings": [finding.to_dict() for finding in ordered_findings],
    }


def format_txt_report(report_data: Dict[str, Any]) -> str:
    """Render structured report data into a readable plain-text report."""
    lines: List[str] = []
    sep = "=" * 78
    subsep = "-" * 78

    lines.append(sep)
    lines.append(f"VulniScope v{report_data['version']} - Security Assessment Report")
    lines.append(sep)
    lines.append(f"Target URL      : {report_data['target_url']}")
    lines.append(f"Scan Timestamp  : {report_data['scan_timestamp']}")
    lines.append(f"Duration        : {report_data['duration_seconds']}s")
    lines.append("")
    lines.append("Scan Configuration:")
    for key, value in report_data.get("scan_configuration", {}).items():
        lines.append(f"  - {key}: {value}")

    lines.append("")
    lines.append(subsep)
    lines.append("Summary")
    lines.append(subsep)
    summary = report_data["summary"]
    lines.append(f"Total Checks Performed : {summary['total_checks_performed']}")
    lines.append(f"Total Findings         : {summary['total_findings']}")
    lines.append("Severity Distribution  :")
    for sev in Severity:
        count = summary["severity_distribution"].get(sev.value, 0)
        lines.append(f"  - {sev.value:<14}: {count}")

    errors = report_data.get("errors", [])
    if errors:
        lines.append("")
        lines.append(subsep)
        lines.append("Module Warnings / Errors")
        lines.append(subsep)
        for err in errors:
            lines.append(f"  * {err}")

    lines.append("")
    lines.append(subsep)
    lines.append("Detailed Findings")
    lines.append(subsep)

    findings = report_data.get("findings", [])
    if not findings:
        lines.append("No findings recorded.")
    else:
        for idx, item in enumerate(findings, start=1):
            lines.append("")
            lines.append(f"[{idx}] [{item['severity'].upper()}] {item['title']}")
            lines.append(f"    Module          : {item['module']}")
            lines.append(f"    Severity Reason : {item['severity_reason']}")
            lines.append(f"    Description     : {item['description']}")
            lines.append(f"    Evidence        : {item['evidence']}")
            lines.append(f"    Impact          : {item['impact']}")
            lines.append(f"    Remediation     : {item['remediation']}")
            metadata = item.get("metadata") or {}
            if metadata:
                lines.append("    Details         :")
                for m_key, m_val in metadata.items():
                    lines.append(f"      - {m_key}: {m_val}")

    lines.append("")
    lines.append(sep)
    lines.append("End of VulniScope Report")
    lines.append(sep)
    return "\n".join(lines) + "\n"


def generate_unique_stem(target_url: str, output_dir: Path, timestamp: datetime | None = None) -> str:
    """Build a collision-free filename stem inside output_dir."""
    now = timestamp or datetime.now(timezone.utc)
    ts_str = now.strftime("%Y%m%d_%H%M%S")
    host = _sanitize_host(target_url)
    short_id = uuid.uuid4().hex[:6]
    stem = f"vulniscope_{host}_{ts_str}_{short_id}"
    while (output_dir / f"{stem}.json").exists() or (output_dir / f"{stem}.txt").exists():
        short_id = uuid.uuid4().hex[:6]
        stem = f"vulniscope_{host}_{ts_str}_{short_id}"
    return stem


def save_reports(
    report_data: Dict[str, Any],
    output_dir: Path | str,
    formats: Tuple[str, ...] = ("txt", "json"),
) -> List[Path]:
    """Write TXT and/or JSON reports to disk using unique filenames.

    Args:
        report_data: Structured dictionary produced by ``build_report_data``.
        output_dir: Directory where report files should be written.
        formats: Tuple containing any combination of ``"txt"`` and ``"json"``.

    Returns:
        List of created file paths.
    """
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    stem = generate_unique_stem(report_data["target_url"], target_dir)
    written_paths: List[Path] = []

    if "txt" in formats:
        txt_path = target_dir / f"{stem}.txt"
        txt_path.write_text(format_txt_report(report_data), encoding="utf-8")
        written_paths.append(txt_path)

    if "json" in formats:
        json_path = target_dir / f"{stem}.json"
        json_path.write_text(
            json.dumps(report_data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        written_paths.append(json_path)

    return written_paths
