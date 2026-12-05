"""Unit tests for URL validation, scope control, and HTTP error handling."""

from unittest.mock import MagicMock

import pytest
import requests

from scanner.http_client import (
    HttpClientError,
    SafeHttpClient,
    URLValidationError,
    is_same_scope,
    validate_url,
)


def test_validate_url_accepts_valid_urls():
    assert validate_url("https://example.com") == "https://example.com/"
    assert validate_url("http://127.0.0.1:8080/app") == "http://127.0.0.1:8080/app"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "example.com",
        "ftp://example.com",
        "https://",
        "https://user:pass@example.com",
        "https://exa mple.com",
        "https://example.com:99999",
    ],
)
def test_validate_url_rejects_invalid_urls(bad_url):
    with pytest.raises(URLValidationError):
        validate_url(bad_url)


def test_is_same_scope():
    assert is_same_scope("https://example.com/a", "https://example.com/b")
    assert not is_same_scope("https://example.com/a", "https://evil.com/b")
    assert not is_same_scope("https://example.com/a", "ftp://example.com/b")


def test_http_client_handles_ssl_timeout_and_external_redirect():
    session = MagicMock()
    session.headers = {}

    session.request.side_effect = requests.exceptions.SSLError("cert verify failed")
    client = SafeHttpClient(rate_limit=0, session_factory=lambda: session)
    with pytest.raises(HttpClientError, match="TLS/SSL"):
        client.request("GET", "https://example.com/")

    session.request.side_effect = requests.exceptions.ReadTimeout("timed out")
    with pytest.raises(HttpClientError, match="timed out"):
        client.request("GET", "https://example.com/")

    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.headers = {"Location": "https://external.example.org/login"}
    redirect_resp.close = MagicMock()
    session.request.reset_mock()
    session.request.side_effect = None
    session.request.return_value = redirect_resp

    result = client.request("GET", "https://example.com/")
    assert result.scope_warning is not None
    assert "external host outside target scope" in result.scope_warning
    assert session.request.call_count == 1


def test_http_client_dns_connection_refused_and_cancellation():
    import threading

    from scanner.http_client import ScanCancelledError

    session = MagicMock()
    session.headers = {}
    client = SafeHttpClient(rate_limit=0, session_factory=lambda: session)

    session.request.side_effect = requests.exceptions.ConnectionError(
        "Failed to resolve 'nonexistent.invalid' (NameResolutionError)"
    )
    with pytest.raises(HttpClientError, match="DNS resolution failed"):
        client.request("GET", "https://nonexistent.invalid/")

    session.request.side_effect = requests.exceptions.ConnectionError(
        "ConnectionRefusedError: [Errno 111] Connection refused"
    )
    with pytest.raises(HttpClientError, match="Connection error|Connection refused"):
        client.request("GET", "https://127.0.0.1:9999/")

    cancel_event = threading.Event()
    cancel_event.set()
    cancelled_client = SafeHttpClient(rate_limit=0, cancel_event=cancel_event, session_factory=lambda: session)
    with pytest.raises(ScanCancelledError):
        cancelled_client.request("GET", "https://example.com/")
