"""Unit tests for Exposed Files and Directory Detection."""

from unittest.mock import MagicMock

from scanner.http_client import SafeHttpClient
from scanner.paths import load_wordlist, scan_paths
from utils.severity import Severity


def _make_mock_response(status_code: int, headers: dict | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.close = MagicMock()
    return resp


def test_load_wordlist_filters_comments_and_duplicates(tmp_path):
    wl = tmp_path / "paths.txt"
    wl.write_text("# comment\n\nrobots.txt\n/robots.txt\n/.env\n", encoding="utf-8")
    entries = load_wordlist(wl)
    assert entries == ["/robots.txt", "/.env"]


def test_scan_paths_missing_wordlist(tmp_path):
    client = SafeHttpClient(rate_limit=0)
    result = scan_paths(client, "https://example.com", wordlist_path=tmp_path / "missing.txt")
    assert result.checks_performed == 0
    assert result.errors
    assert "not found" in result.errors[0].lower()


def test_scan_paths_detects_exposures_and_suppresses_soft_404(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("/.git/config\n/robots.txt\n/admin/\n/nonexistent\n", encoding="utf-8")

    def fake_request(method, url, **kwargs):
        if "vulniscope-nonexistent-" in url:
            return _make_mock_response(404)
        if url.endswith("/.git/config"):
            # Simulate HEAD not allowed -> fallback to GET
            if method == "HEAD":
                return _make_mock_response(405)
            return _make_mock_response(200, {"Content-Type": "text/plain", "Content-Length": "128"})
        if url.endswith("/robots.txt"):
            return _make_mock_response(200, {"Content-Type": "text/plain", "Content-Length": "42"})
        if url.endswith("/admin/"):
            return _make_mock_response(403, {"Content-Type": "text/html", "Content-Length": "512"})
        return _make_mock_response(404)

    session = MagicMock()
    session.headers = {}
    session.request.side_effect = fake_request

    client = SafeHttpClient(rate_limit=0, session_factory=lambda: session)
    progress_updates = []
    result = scan_paths(
        client,
        "https://example.com",
        wordlist_path=wl,
        max_workers=2,
        on_progress=lambda done, total: progress_updates.append((done, total)),
    )

    assert result.checks_performed == 4
    assert progress_updates[-1] == (4, 4)

    by_path = {f.metadata["path"]: f for f in result.findings}
    assert by_path["/.git/config"].severity == Severity.CRITICAL
    assert by_path["/robots.txt"].severity == Severity.INFORMATIONAL
    assert by_path["/admin/"].severity == Severity.INFORMATIONAL
    assert "/nonexistent" not in by_path


def test_scan_paths_soft_404_suppression(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("/.env\n", encoding="utf-8")

    def fake_request(method, url, **kwargs):
        # Every path returns 200 with identical catch-all size
        return _make_mock_response(200, {"Content-Type": "text/html", "Content-Length": "1024"})

    session = MagicMock()
    session.headers = {}
    session.request.side_effect = fake_request

    client = SafeHttpClient(rate_limit=0, session_factory=lambda: session)
    result = scan_paths(client, "https://example.com", wordlist_path=wl, max_workers=1)
    assert result.findings == []
    assert any("soft-404" in err.lower() for err in result.errors)
