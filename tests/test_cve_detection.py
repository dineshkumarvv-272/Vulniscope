"""Unit tests for Version and CVE Detection."""

from unittest.mock import patch

import requests

from scanner.cve_detection import compare_versions, detect_cves
from scanner.server_info import DetectedTechnology
from utils.severity import Severity


def test_compare_versions():
    assert compare_versions("2.4.49", "2.4.50") == -1
    assert compare_versions("2.4.49", "2.4.49") == 0
    assert compare_versions("2.4.56", "2.4.49") == 1
    assert compare_versions("1.1.1t", "1.1.1u") == -1
    assert compare_versions("2.4.49-ubuntu1", "2.4.49") == 0


def test_detect_cves_local_match_indicator():
    techs = [
        DetectedTechnology(
            software="apache",
            version="2.4.49",
            source_header="Server",
            raw_banner="Apache/2.4.49 (Unix)",
        )
    ]
    result = detect_cves(techs, use_nvd=False)
    assert result.checks_performed == 1
    assert not result.errors
    cve_ids = {f.metadata.get("cve_id") for f in result.findings}
    assert "CVE-2021-41773" in cve_ids
    assert "CVE-2021-42013" in cve_ids
    for finding in result.findings:
        assert finding.metadata["match_confidence"] == "Potential Version Match (Indicator Only)"
        assert "not proof of exploitability" in finding.evidence.lower()


def test_detect_cves_unknown_version():
    techs = [
        DetectedTechnology(
            software="nginx",
            version=None,
            source_header="Server",
            raw_banner="nginx",
        )
    ]
    result = detect_cves(techs, use_nvd=False)
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.INFORMATIONAL
    assert "Unknown Version" in result.findings[0].title


def test_detect_cves_nvd_failure_is_graceful():
    techs = [
        DetectedTechnology(
            software="nginx",
            version="1.20.0",
            source_header="Server",
            raw_banner="nginx/1.20.0",
        )
    ]
    with patch("scanner.cve_detection.requests.get", side_effect=requests.Timeout("NVD timeout")):
        result = detect_cves(techs, use_nvd=True)

    # Local CVEs still returned despite NVD failure
    assert any(f.metadata.get("cve_id") == "CVE-2021-23017" for f in result.findings)
    assert len(result.errors) == 1
    assert "NVD API lookup failed" in result.errors[0]
