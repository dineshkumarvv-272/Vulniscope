"""URL validation, scope enforcement, rate-limited HTTP client, and error handling."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional
from urllib.parse import urljoin, urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter

DEFAULT_USER_AGENT = "VulniScope/1.0 (+Authorized Security Assessment Tool)"
MAX_REDIRECTS = 5

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$"
)


class URLValidationError(ValueError):
    """Raised when a target URL is malformed or uses an unsupported scheme."""


class HttpClientError(Exception):
    """Raised when an HTTP request fails due to network, TLS, or scope errors."""


class ScanCancelledError(Exception):
    """Raised when a scan is cancelled via the cancellation event."""


def validate_url(raw_url: str) -> str:
    """Validate and normalize a target HTTP/HTTPS URL.

    Raises:
        URLValidationError: If the URL is empty, contains invalid characters,
            uses an unsupported scheme, or lacks a valid hostname/port.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("Target URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise URLValidationError("Target URL cannot be empty.")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise URLValidationError("Target URL contains invalid whitespace or control characters.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise URLValidationError(
            f"Unsupported URL scheme '{parsed.scheme or 'none'}'. Use http:// or https://."
        )

    if not parsed.netloc or not parsed.hostname:
        raise URLValidationError("Target URL must include a valid hostname.")

    if parsed.username or parsed.password:
        raise URLValidationError("Embedded credentials in URLs are not permitted.")

    hostname = parsed.hostname.lower()
    is_ipv6 = ":" in hostname
    if not is_ipv6 and not _IPV4_RE.match(hostname) and not _HOSTNAME_RE.match(hostname):
        raise URLValidationError(f"Invalid hostname '{parsed.hostname}'.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("Target URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError(f"Port {port} is out of valid range (1-65535).")

    normalized_path = parsed.path or "/"
    return urlunparse((scheme, parsed.netloc, normalized_path, "", parsed.query, ""))


def is_same_scope(base_url: str, candidate_url: str) -> bool:
    """Return True if candidate_url targets the same host as base_url over HTTP/HTTPS."""
    base_parsed = urlparse(base_url)
    cand_parsed = urlparse(candidate_url)
    if cand_parsed.scheme.lower() not in ("http", "https"):
        return False
    base_host = (base_parsed.hostname or "").lower()
    cand_host = (cand_parsed.hostname or "").lower()
    return bool(base_host and cand_host == base_host)


class RateLimiter:
    """Thread-safe minimum-interval rate limiter."""

    def __init__(self, requests_per_second: float) -> None:
        self.interval = 1.0 / requests_per_second if requests_per_second > 0 else 0.0
        self._lock = threading.Lock()
        self._next_allowed = 0.0

    def wait(self, cancel_event: Optional[threading.Event] = None) -> None:
        """Sleep if needed to enforce the configured rate limit."""
        if self.interval <= 0:
            if cancel_event and cancel_event.is_set():
                raise ScanCancelledError("Scan cancelled by user.")
            return

        with self._lock:
            now = time.monotonic()
            delay = self._next_allowed - now
            if delay > 0:
                self._next_allowed = self._next_allowed + self.interval
            else:
                delay = 0.0
                self._next_allowed = now + self.interval

        if delay > 0:
            if cancel_event:
                if cancel_event.wait(delay):
                    raise ScanCancelledError("Scan cancelled by user.")
            else:
                time.sleep(delay)
        elif cancel_event and cancel_event.is_set():
            raise ScanCancelledError("Scan cancelled by user.")


@dataclass
class HttpResponseData:
    """Normalized lightweight HTTP response metadata returned by SafeHttpClient."""

    url: str
    final_url: str
    status_code: int
    headers: Dict[str, str]
    redirect_chain: list[str]
    scope_warning: Optional[str] = None


class SafeHttpClient:
    """Scope-aware, rate-limited HTTP client with TLS verification enabled by default."""

    def __init__(
        self,
        timeout: float = 10.0,
        verify_tls: bool = True,
        rate_limit: float = 5.0,
        user_agent: str = DEFAULT_USER_AGENT,
        cancel_event: Optional[threading.Event] = None,
        session_factory: Optional[callable] = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("Timeout must be greater than 0.")
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.rate_limiter = RateLimiter(rate_limit)
        self.user_agent = user_agent
        self.cancel_event = cancel_event or threading.Event()
        self._thread_local = threading.local()
        self._session_factory = session_factory

    def _get_session(self) -> requests.Session:
        session = getattr(self._thread_local, "session", None)
        if session is None:
            if self._session_factory is not None:
                session = self._session_factory()
            else:
                session = requests.Session()
                adapter = HTTPAdapter(pool_connections=10, pool_maxsize=10)
                session.mount("http://", adapter)
                session.mount("https://", adapter)
            session.headers.update({"User-Agent": self.user_agent})
            self._thread_local.session = session
        return session

    def request(
        self,
        method: str,
        url: str,
        follow_same_scope_redirects: bool = True,
        stream: bool = True,
    ) -> HttpResponseData:
        """Execute a safe HTTP request with rate limiting, error wrapping, and scope checks."""
        if method.upper() not in ("GET", "HEAD"):
            raise ValueError(f"Unsafe HTTP method '{method}' is not allowed.")

        current_url = url
        redirect_chain: list[str] = []
        scope_warning: Optional[str] = None

        for _ in range(MAX_REDIRECTS + 1):
            self.rate_limiter.wait(self.cancel_event)
            response = self._send_single(method.upper(), current_url, stream=stream)
            try:
                status_code = int(response.status_code)
                headers = {str(k): str(v) for k, v in response.headers.items()}
                location = response.headers.get("Location") or response.headers.get("location")
            finally:
                response.close()

            if status_code in (301, 302, 303, 307, 308) and location:
                next_url = urljoin(current_url, location)
                if not follow_same_scope_redirects:
                    return HttpResponseData(
                        url=url,
                        final_url=current_url,
                        status_code=status_code,
                        headers=headers,
                        redirect_chain=redirect_chain,
                    )

                if not is_same_scope(url, next_url):
                    scope_warning = (
                        f"Stopped following redirect to external host outside target scope: {next_url}"
                    )
                    return HttpResponseData(
                        url=url,
                        final_url=current_url,
                        status_code=status_code,
                        headers=headers,
                        redirect_chain=redirect_chain,
                        scope_warning=scope_warning,
                    )

                redirect_chain.append(next_url)
                current_url = next_url
                continue

            return HttpResponseData(
                url=url,
                final_url=current_url,
                status_code=status_code,
                headers=headers,
                redirect_chain=redirect_chain,
                scope_warning=scope_warning,
            )

        raise HttpClientError(f"Exceeded maximum redirect limit ({MAX_REDIRECTS}) for {url}.")

    def _send_single(self, method: str, url: str, stream: bool) -> requests.Response:
        if self.cancel_event.is_set():
            raise ScanCancelledError("Scan cancelled by user.")

        session = self._get_session()
        try:
            return session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                verify=self.verify_tls,
                allow_redirects=False,
                stream=stream,
            )
        except requests.exceptions.SSLError as exc:
            raise HttpClientError(
                f"TLS/SSL certificate verification failed for {url}: {exc}"
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise HttpClientError(f"Request timed out after {self.timeout}s for {url}.") from exc
        except requests.exceptions.ConnectionError as exc:
            msg = str(exc)
            if "NameResolutionError" in msg or "getaddrinfo" in msg or "Failed to resolve" in msg:
                raise HttpClientError(f"DNS resolution failed for {url}.") from exc
            if (
                "ConnectionRefusedError" in msg
                or "Connection refused" in msg
                or "actively refused" in msg
                or "10061" in msg
            ):
                raise HttpClientError(f"Connection refused by target {url}.") from exc
            raise HttpClientError(f"Connection error while contacting {url}: {exc}") from exc
        except requests.exceptions.RequestException as exc:
            raise HttpClientError(f"HTTP request failed for {url}: {exc}") from exc
