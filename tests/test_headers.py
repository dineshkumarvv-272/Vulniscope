"""Unit tests for HTTP Security Header Analysis."""

from scanner.headers import analyze_headers
from utils.severity import Severity


def test_all_headers_missing_https():
    result = analyze_headers({}, "https://example.com/")
    assert result.checks_performed == 7
    assert len(result.findings) == 7

    by_header = {f.metadata["header"]: f for f in result.findings}
    assert by_header["Content-Security-Policy"].severity == Severity.MEDIUM
    assert by_header["Strict-Transport-Security"].severity == Severity.MEDIUM
    assert by_header["X-Content-Type-Options"].severity == Severity.LOW
    assert by_header["X-Frame-Options"].severity == Severity.MEDIUM
    assert by_header["X-XSS-Protection"].severity == Severity.INFORMATIONAL
    assert by_header["Referrer-Policy"].severity == Severity.LOW
    assert by_header["Permissions-Policy"].severity == Severity.INFORMATIONAL
    # Ensure missing headers are not blindly marked Critical
    assert all(f.severity != Severity.CRITICAL for f in result.findings)


def test_strong_headers_configuration():
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "X-XSS-Protection": "0",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), camera=()",
    }
    result = analyze_headers(headers, "https://example.com/")
    assert all(f.severity == Severity.INFORMATIONAL for f in result.findings)


def test_weak_csp_and_short_hsts_and_frame_ancestors_mitigation():
    headers = {
        "content-security-policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'self'",
        "strict-transport-security": "max-age=3600",
        "x-content-type-options": "sniff",
        "x-xss-protection": "1",
        "referrer-policy": "unsafe-url",
        "permissions-policy": "geolocation=*",
    }
    result = analyze_headers(headers, "https://example.com/")
    by_header = {f.metadata["header"]: f for f in result.findings}

    assert by_header["Content-Security-Policy"].severity == Severity.MEDIUM
    assert by_header["Strict-Transport-Security"].severity == Severity.LOW
    assert by_header["X-Content-Type-Options"].severity == Severity.LOW
    # Missing X-Frame-Options mitigated by CSP frame-ancestors
    assert by_header["X-Frame-Options"].severity == Severity.INFORMATIONAL
    assert by_header["X-XSS-Protection"].severity == Severity.LOW
    assert by_header["Referrer-Policy"].severity == Severity.LOW
    assert by_header["Permissions-Policy"].severity == Severity.LOW


def test_plaintext_http_hsts_warning():
    result = analyze_headers(
        {"Strict-Transport-Security": "max-age=31536000; includeSubDomains"},
        "http://example.com/",
    )
    by_header = {f.metadata["header"]: f for f in result.findings}
    assert by_header["Strict-Transport-Security"].severity == Severity.MEDIUM
    assert "Plaintext HTTP" in by_header["Strict-Transport-Security"].title
