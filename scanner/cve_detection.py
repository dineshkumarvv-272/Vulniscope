"""Module 3: Version and CVE Detection (Local Dataset + Optional NVD Lookup)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

from scanner.server_info import DetectedTechnology
from utils.severity import Finding, ModuleResult, Severity, classify_cvss_score

MODULE_NAME = "Version & CVE Detection"
DEFAULT_CVE_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cve_db.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

_VERSION_TOKEN_RE = re.compile(r"(\d+|[a-zA-Z]+)")


def parse_version_tuple(version_str: str) -> Tuple[Tuple[int, Any], ...]:
    """Convert a version string like '2.4.49' or '1.1.1t' into a comparable tuple.

    Strips distribution suffixes after '-' or '+' (e.g. '2.4.49-1ubuntu4' -> '2.4.49').
    """
    core = re.split(r"[-+~]", version_str.strip(), maxsplit=1)[0]
    tokens = _VERSION_TOKEN_RE.findall(core)
    parsed: List[Tuple[int, Any]] = []
    for tok in tokens:
        if tok.isdigit():
            parsed.append((0, int(tok)))
        else:
            parsed.append((1, tok.lower()))
    return tuple(parsed)


def compare_versions(v1: str, v2: str) -> int:
    """Compare two version strings: returns -1 if v1 < v2, 0 if equal, 1 if v1 > v2."""
    t1 = parse_version_tuple(v1)
    t2 = parse_version_tuple(v2)
    max_len = max(len(t1), len(t2))
    p1 = t1 + ((0, 0),) * (max_len - len(t1))
    p2 = t2 + ((0, 0),) * (max_len - len(t2))
    for a, b in zip(p1, p2):
        if a[0] != b[0]:
            return -1 if a[0] < b[0] else 1
        if a[1] != b[1]:
            return -1 if a[1] < b[1] else 1
    return 0


def version_matches_entry(version: str, entry: Dict[str, Any]) -> bool:
    """Determine whether a detected version falls inside a CVE entry's affected range."""
    exact_list = entry.get("affected_versions")
    if exact_list:
        for candidate in exact_list:
            if compare_versions(version, str(candidate)) == 0:
                return True
        return False

    gte = entry.get("version_gte")
    lt = entry.get("version_lt")
    lte = entry.get("version_lte")

    if gte and compare_versions(version, str(gte)) < 0:
        return False
    if lt and compare_versions(version, str(lt)) >= 0:
        return False
    if lte and compare_versions(version, str(lte)) > 0:
        return False

    return bool(gte or lt or lte)


def load_local_cve_db(db_path: Path = DEFAULT_CVE_DB_PATH) -> List[Dict[str, Any]]:
    """Load CVE records from the local JSON dataset."""
    if not db_path.exists():
        raise FileNotFoundError(f"Local CVE database not found at {db_path}")
    raw = json.loads(db_path.read_text(encoding="utf-8"))
    cves = raw.get("cves", [])
    if not isinstance(cves, list):
        raise ValueError("Invalid local CVE database format: 'cves' must be a list.")
    return cves


def query_nvd_api(
    software: str,
    version: str,
    timeout: float = 8.0,
    verify_tls: bool = True,
) -> List[Dict[str, Any]]:
    """Query the NVD CVE 2.0 API for a software/version keyword pair."""
    params = {
        "keywordSearch": f"{software} {version}",
        "resultsPerPage": 5,
    }
    response = requests.get(
        NVD_API_URL,
        params=params,
        timeout=timeout,
        verify=verify_tls,
        headers={"User-Agent": "VulniScope/1.0"},
    )
    response.raise_for_status()
    payload = response.json()

    results: List[Dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue

        descriptions = cve.get("descriptions", [])
        desc_text = next(
            (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
            "No English description provided by NVD.",
        )

        cvss_score: Optional[float] = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(key)
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                if "baseScore" in cvss_data:
                    cvss_score = float(cvss_data["baseScore"])
                    break

        results.append(
            {
                "cve_id": cve_id,
                "description": desc_text,
                "cvss_score": cvss_score,
                "reference_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "source": "NVD API v2.0 (keyword match)",
            }
        )
    return results


def _software_matches_entry(software: str, entry: Dict[str, Any]) -> bool:
    norm = software.strip().lower()
    primary = str(entry.get("software", "")).strip().lower()
    aliases = [str(a).strip().lower() for a in entry.get("aliases", [])]
    return norm == primary or norm in aliases


def detect_cves(
    technologies: List[DetectedTechnology],
    cve_db_path: Path = DEFAULT_CVE_DB_PATH,
    use_nvd: bool = False,
    timeout: float = 8.0,
    verify_tls: bool = True,
) -> ModuleResult:
    """Correlate detected software technologies and versions against CVE records."""
    findings: List[Finding] = []
    errors: List[str] = []
    checks = 0

    try:
        local_cves = load_local_cve_db(cve_db_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return ModuleResult(
            module_name=MODULE_NAME,
            checks_performed=0,
            findings=[],
            errors=[f"Failed to load local CVE database: {exc}"],
        )

    if not technologies:
        findings.append(
            Finding(
                module=MODULE_NAME,
                title="No Software Signatures Available for CVE Correlation",
                severity=Severity.INFORMATIONAL,
                severity_reason="No server or framework version headers were detected to query against CVE data.",
                description="CVE correlation could not identify software candidates because response headers did not expose software signatures.",
                evidence="0 technology signatures extracted from HTTP response headers.",
                impact="No direct vulnerability indicator derived from headers; verify component versions internally via dependency/SBOM audits.",
                remediation="Continue hiding server version banners externally while tracking patch levels internally.",
            )
        )
        return ModuleResult(
            module_name=MODULE_NAME,
            checks_performed=1,
            findings=findings,
        )

    seen_cves: set[tuple[str, str, str]] = set()

    for tech in technologies:
        checks += 1
        if not tech.version:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    title=f"Unknown Version for '{tech.software}' (CVE Matching Skipped)",
                    severity=Severity.INFORMATIONAL,
                    severity_reason="Software name was detected without a version number, preventing reliable CVE matching.",
                    description=(
                        f"Detected '{tech.software}' from header '{tech.source_header}', "
                        "but no version identifier was disclosed."
                    ),
                    evidence=f"{tech.source_header}: {tech.raw_banner}",
                    impact="Version-based CVE indicators cannot be determined passively when version numbers are omitted.",
                    remediation="Verify the installed software version on the host directly to ensure security patches are current.",
                    metadata={
                        "software": tech.software,
                        "version": "Unknown",
                        "match_confidence": "Uncertain / Version Not Disclosed",
                    },
                )
            )
            continue

        matched_for_tech = 0
        for entry in local_cves:
            if not _software_matches_entry(tech.software, entry):
                continue
            if not version_matches_entry(tech.version, entry):
                continue

            cve_id = str(entry["cve_id"])
            dedup_key = (tech.software, tech.version, cve_id)
            if dedup_key in seen_cves:
                continue
            seen_cves.add(dedup_key)
            matched_for_tech += 1

            cvss = entry.get("cvss_score")
            cvss_float = float(cvss) if cvss is not None else None
            severity, sev_reason = classify_cvss_score(cvss_float)

            findings.append(
                Finding(
                    module=MODULE_NAME,
                    title=f"Potential CVE Indicator: {cve_id} ({tech.software} {tech.version})",
                    severity=severity,
                    severity_reason=sev_reason,
                    description=str(entry.get("description", "")),
                    evidence=(
                        f"Header '{tech.source_header}: {tech.raw_banner}' matched local CVE record "
                        f"{cve_id}. Note: version matching is an indicator, not proof of exploitability."
                    ),
                    impact=(
                        "If running an unpatched build of this version with vulnerable modules/configurations "
                        "enabled, the application may be exposed to this CVE."
                    ),
                    remediation=(
                        f"Verify the exact package patch level of {tech.software} (accounting for OS backports) "
                        "and upgrade to a patched release if affected."
                    ),
                    metadata={
                        "software": tech.software,
                        "version": tech.version,
                        "cve_id": cve_id,
                        "cvss_score": cvss_float,
                        "reference_url": entry.get("reference_url"),
                        "match_confidence": "Potential Version Match (Indicator Only)",
                        "data_source": "Local CVE Dataset",
                    },
                )
            )

        if use_nvd:
            try:
                nvd_hits = query_nvd_api(
                    tech.software,
                    tech.version,
                    timeout=timeout,
                    verify_tls=verify_tls,
                )
                for hit in nvd_hits:
                    cve_id = hit["cve_id"]
                    dedup_key = (tech.software, tech.version, cve_id)
                    if dedup_key in seen_cves:
                        continue
                    seen_cves.add(dedup_key)
                    matched_for_tech += 1
                    cvss_float = hit.get("cvss_score")
                    severity, sev_reason = classify_cvss_score(cvss_float)
                    findings.append(
                        Finding(
                            module=MODULE_NAME,
                            title=f"Potential CVE Indicator (NVD): {cve_id} ({tech.software} {tech.version})",
                            severity=severity,
                            severity_reason=sev_reason,
                            description=hit["description"],
                            evidence=(
                                f"NVD keyword query for '{tech.software} {tech.version}' returned {cve_id}. "
                                "Keyword matches may require manual CPE/version verification."
                            ),
                            impact="Potential vulnerability indicator based on NVD search results.",
                            remediation=(
                                f"Review {hit['reference_url']} and verify whether the deployed version "
                                f"and configuration of {tech.software} are affected."
                            ),
                            metadata={
                                "software": tech.software,
                                "version": tech.version,
                                "cve_id": cve_id,
                                "cvss_score": cvss_float,
                                "reference_url": hit["reference_url"],
                                "match_confidence": "Uncertain Keyword Match (Verify CPE)",
                                "data_source": "NVD API v2.0",
                            },
                        )
                    )
            except (requests.RequestException, ValueError, KeyError) as exc:
                errors.append(
                    f"NVD API lookup failed for {tech.software}/{tech.version}: {exc}. "
                    "Local CVE dataset results were still evaluated."
                )

        if matched_for_tech == 0:
            findings.append(
                Finding(
                    module=MODULE_NAME,
                    title=f"No Known CVEs Matched Locally for {tech.software} {tech.version}",
                    severity=Severity.INFORMATIONAL,
                    severity_reason="Detected version did not match CVE entries in the active dataset.",
                    description=(
                        f"Checked '{tech.software}' version '{tech.version}' against the CVE dataset "
                        "and found no matching records."
                    ),
                    evidence=f"{tech.source_header}: {tech.raw_banner}",
                    impact="Absence of a match in the local dataset does not guarantee the software is free of vulnerabilities.",
                    remediation="Ensure vendor advisories and OS package updates are monitored regularly.",
                    metadata={
                        "software": tech.software,
                        "version": tech.version,
                        "match_confidence": "No Match in Checked Dataset",
                    },
                )
            )

    return ModuleResult(
        module_name=MODULE_NAME,
        checks_performed=checks,
        findings=findings,
        errors=errors,
    )
