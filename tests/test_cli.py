"""Integration tests for the VulniScope CLI workflow with mocked HTTP responses."""

from unittest.mock import MagicMock

from scanner.http_client import SafeHttpClient
from vulniscope import build_parser, run_scan


def _resp(status_code: int, headers: dict | None = None):
    m = MagicMock()
    m.status_code = status_code
    m.headers = headers or {}
    m.close = MagicMock()
    return m


def test_cli_full_scan_with_mocked_http(tmp_path):
    wordlist = tmp_path / "wl.txt"
    wordlist.write_text("/robots.txt\n/.env\n", encoding="utf-8")
    out_dir = tmp_path / "reports"

    def fake_request(method, url, **kwargs):
        if url == "https://example.com/":
            return _resp(
                200,
                {
                    "Server": "Apache/2.4.49",
                    "X-Content-Type-Options": "nosniff",
                },
            )
        if url.endswith("/robots.txt"):
            return _resp(200, {"Content-Type": "text/plain", "Content-Length": "25"})
        if url.endswith("/.env"):
            return _resp(404)
        return _resp(404)

    session = MagicMock()
    session.headers = {}
    session.request.side_effect = fake_request
    client = SafeHttpClient(rate_limit=0, session_factory=lambda: session)

    parser = build_parser()
    args = parser.parse_args(
        [
            "-u",
            "https://example.com",
            "--all",
            "--no-nvd",
            "--no-color",
            "-w",
            str(wordlist),
            "-o",
            str(out_dir),
        ]
    )

    exit_code = run_scan(args, client=client)
    assert exit_code == 0

    generated = list(out_dir.iterdir())
    assert len(generated) == 2
    assert any(p.suffix == ".txt" for p in generated)
    assert any(p.suffix == ".json" for p in generated)


def test_cli_invalid_url_returns_exit_2():
    parser = build_parser()
    args = parser.parse_args(["-u", "not-a-valid-url", "--no-color", "--no-report"])
    assert run_scan(args) == 2
