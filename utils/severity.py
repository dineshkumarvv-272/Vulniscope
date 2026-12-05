"""Centralized severity classification and finding models for VulniScope."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List


class Severity(str, Enum):
    """Standardized vulnerability severity levels ordered from highest to lowest."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"

    @property
    def rank(self) -> int:
        """Return numeric rank for sorting (0 = highest severity)."""
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFORMATIONAL: 4,
        }
        return order[self]

    @property
    def description(self) -> str:
        """Return a concise explanation of the severity classification."""
        return SEVERITY_DEFINITIONS[self]


SEVERITY_DEFINITIONS: Dict[Severity, str] = {
    Severity.CRITICAL: (
        "Confirmed or directly accessible exposure of highly sensitive assets "
        "(such as source repositories, database dumps, or secrets) or severe "
        "known vulnerabilities with critical CVSS ratings."
    ),
    Severity.HIGH: (
        "Significant security weakness, high-impact misconfiguration, or "
        "sensitive administrative/diagnostic exposure that substantially "
        "increases attack surface."
    ),
    Severity.MEDIUM: (
        "Moderate security misconfiguration (such as missing core browser "
        "protections like CSP/HSTS) or medium-severity component indicator "
        "requiring defense-in-depth remediation."
    ),
    Severity.LOW: (
        "Minor hardening gap, limited information disclosure, or low-impact "
        "configuration weakness that provides limited assistance to an attacker."
    ),
    Severity.INFORMATIONAL: (
        "Observational finding, verified secure configuration, or non-sensitive "
        "metadata useful for security posture visibility."
    ),
}


def classify_cvss_score(score: float | None) -> tuple[Severity, str]:
    """Map a CVSS v3 base score to a VulniScope Severity and explanation.

    Version-matched CVEs are indicators rather than confirmed exploits, so the
    rationale explicitly states the CVSS score and indicator status.
    """
    if score is None:
        return (
            Severity.LOW,
            "No CVSS score available; classified as Low pending manual version verification.",
        )
    if score < 0.0 or score > 10.0:
        raise ValueError(f"CVSS score must be between 0.0 and 10.0, got {score}")

    if score >= 9.0:
        return (
            Severity.CRITICAL,
            f"CVSS base score {score:.1f} (>= 9.0 Critical). Treated as a potential version-based indicator requiring patch verification.",
        )
    if score >= 7.0:
        return (
            Severity.HIGH,
            f"CVSS base score {score:.1f} (7.0-8.9 High). Treated as a potential version-based indicator requiring patch verification.",
        )
    if score >= 4.0:
        return (
            Severity.MEDIUM,
            f"CVSS base score {score:.1f} (4.0-6.9 Medium). Treated as a potential version-based indicator requiring review.",
        )
    if score > 0.0:
        return (
            Severity.LOW,
            f"CVSS base score {score:.1f} (0.1-3.9 Low). Treated as a potential version-based indicator.",
        )
    return (
        Severity.INFORMATIONAL,
        "CVSS base score 0.0 (Informational).",
    )


@dataclass
class Finding:
    """Structured security finding produced by a VulniScope scanner module."""

    module: str
    title: str
    severity: Severity
    severity_reason: str
    description: str
    evidence: str
    impact: str
    remediation: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize finding into a JSON-friendly dictionary."""
        return {
            "module": self.module,
            "title": self.title,
            "severity": self.severity.value,
            "severity_reason": self.severity_reason,
            "description": self.description,
            "evidence": self.evidence,
            "impact": self.impact,
            "remediation": self.remediation,
            "metadata": self.metadata,
        }


@dataclass
class ModuleResult:
    """Result container returned by an individual scanner module."""

    module_name: str
    checks_performed: int = 0
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


def count_by_severity(findings: Iterable[Finding]) -> Dict[str, int]:
    """Return a count of findings keyed by each Severity label."""
    counts: Dict[str, int] = {sev.value: 0 for sev in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def sort_findings(findings: Iterable[Finding]) -> List[Finding]:
    """Return findings sorted by severity (Critical -> Informational), then module and title."""
    return sorted(
        findings,
        key=lambda f: (f.severity.rank, f.module, f.title),
    )
