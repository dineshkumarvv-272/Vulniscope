"""Unit tests for Server Information Disclosure & Technology Fingerprinting."""

from scanner.server_info import analyze_server_info, extract_technologies
from utils.severity import Severity


def test_extract_technologies_with_versions():
    headers = {
        "Server": "Apache/2.4.49 (Ubuntu) OpenSSL/1.1.1k",
        "X-Powered-By": "PHP/7.4.3",
    }
    techs = extract_technologies(headers)
    pairs = {(t.software, t.version) for t in techs}
    assert ("apache", "2.4.49") in pairs
    assert ("openssl", "1.1.1k") in pairs
    assert ("php", "7.4.3") in pairs


def test_analyze_server_info_version_vs_generic_banner():
    headers = {
        "Server": "nginx/1.18.0",
        "X-Powered-By": "Express",
    }
    result = analyze_server_info(headers)
    assert result.checks_performed == 8
    assert len(result.findings) == 2

    by_header = {f.metadata["header"]: f for f in result.findings}
    assert by_header["Server"].severity == Severity.LOW
    assert by_header["X-Powered-By"].severity == Severity.INFORMATIONAL
    assert "reconnaissance" in by_header["Server"].impact.lower()


def test_analyze_server_info_no_disclosure():
    result = analyze_server_info({"Content-Type": "text/html"})
    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.INFORMATIONAL
    assert "No Server or Technology Disclosure" in result.findings[0].title
