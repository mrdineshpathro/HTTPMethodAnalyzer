"""Rate-limited HTTP transport with explicit redirect scope controls."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

from requests import Session
from requests.exceptions import (
    ConnectionError,
    InvalidSchema,
    InvalidURL,
    ProxyError,
    RequestException,
    SSLError,
    Timeout,
)

from .constants import BASE_HEADER_NAMES, REDIRECT_STATUSES, SENSITIVE_HEADERS
from .models import HTTPResult, RedirectRecord
from .security import redact_secrets

logger = logging.getLogger(__name__)
RETRYABLE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE", "PROPFIND", "REPORT", "SEARCH"}
RETRYABLE_STATUSES = {429, 502, 503, 504}
MAX_RETRY_DELAY_SECONDS = 60.0


class RateLimiter:
    """Enforce one global minimum interval across concurrent worker threads."""

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self._last_request_started: float | None = None
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            if self._last_request_started is not None:
                remaining = self.interval - (now - self._last_request_started)
                if remaining > 0:
                    time.sleep(remaining)
            self._last_request_started = time.monotonic()


class RequestEngine:
    """Issue bodyless requests while enforcing redirect and rate policies."""

    def __init__(
        self,
        session: Session,
        headers: Mapping[str, str],
        timeout: float,
        verify: bool | str,
        proxies: Mapping[str, str] | None,
        rate_limiter: RateLimiter,
        follow_redirects: bool,
        allow_cross_host_redirects: bool,
        max_redirects: int,
        max_retries: int = 0,
        retry_backoff: float = 0.5,
    ) -> None:
        self.session = session
        self.base_headers = dict(headers)
        self.timeout = timeout
        self.verify = verify
        self.proxies = dict(proxies) if proxies else None
        self.rate_limiter = rate_limiter
        self.follow_redirects = follow_redirects
        self.allow_cross_host_redirects = allow_cross_host_redirects
        self.max_redirects = max_redirects
        self.max_retries = max_retries
        self.retry_backoff = retry_backoff

    def request(
        self,
        method: str,
        url: str,
        *,
        request_type: str = "OPTIONS_ANALYSIS",
        attempt: int = 1,
        auth_context: str = "none",
        extra_headers: Mapping[str, str] | None = None,
        strip_sensitive_headers: bool = False,
        baseline_headers_only: bool = False,
    ) -> HTTPResult:
        current_url = url
        current_headers = dict(self.base_headers)
        if baseline_headers_only:
            current_headers = {
                name: value
                for name, value in current_headers.items()
                if name.lower() in BASE_HEADER_NAMES
            }
        elif strip_sensitive_headers:
            current_headers = {
                name: value
                for name, value in current_headers.items()
                if name.lower() not in SENSITIVE_HEADERS
            }
        if extra_headers:
            current_headers.update(extra_headers)
        redirects: list[RedirectRecord] = []
        operation_duration_ms = 0.0
        total_retries = 0
        retry_statuses: list[int] = []
        retry_delays: list[float] = []

        while True:
            current_retries = 0
            while True:
                self.rate_limiter.wait()
                logger.debug("Sending %s request to configured target", method)
                request_started = time.perf_counter()
                try:
                    response = self.session.request(
                        method,
                        current_url,
                        headers=current_headers,
                        data=None,
                        timeout=(self.timeout, self.timeout),
                        verify=self.verify,
                        proxies=self.proxies,
                        allow_redirects=False,
                        stream=True,
                    )
                except RequestException:
                    operation_duration_ms += (
                        time.perf_counter() - request_started
                    ) * 1000
                    if not self._can_retry(method, current_retries):
                        raise
                    delay = self._retry_delay(None, current_retries)
                    current_retries += 1
                    total_retries += 1
                    retry_delays.append(round(delay, 3))
                    logger.info(
                        "Retrying %s after request error (attempt %d)",
                        method,
                        current_retries,
                    )
                    if delay:
                        time.sleep(delay)
                    continue
                operation_duration_ms += (time.perf_counter() - request_started) * 1000
                if response.status_code in RETRYABLE_STATUSES and self._can_retry(
                    method, current_retries
                ):
                    delay = self._retry_delay(
                        response.headers.get("Retry-After"), current_retries
                    )
                    current_retries += 1
                    total_retries += 1
                    retry_statuses.append(response.status_code)
                    retry_delays.append(round(delay, 3))
                    logger.info(
                        "Retrying %s after HTTP %d (attempt %d)",
                        method,
                        response.status_code,
                        current_retries,
                    )
                    response.close()
                    if delay:
                        time.sleep(delay)
                    continue
                break
            try:
                result = HTTPResult(
                    method=method,
                    requested_url=url,
                    final_url=current_url,
                    status_code=response.status_code,
                    reason=response.reason or "",
                    headers=dict(response.headers),
                    request_type=request_type,
                    attempt=attempt,
                    duration_ms=round(operation_duration_ms, 3),
                    auth_context=auth_context,
                    retries_used=total_retries,
                    retry_statuses=list(retry_statuses),
                    retry_delays=list(retry_delays),
                    declared_body_size=self._content_length(response.headers),
                    response_header_size=self._header_size(response.headers),
                    redirects=list(redirects),
                )
                if response.status_code not in REDIRECT_STATUSES:
                    return result

                location = response.headers.get("Location")
                destination, followed, note = self._redirect_decision(
                    method,
                    current_url,
                    location,
                    response.status_code,
                    len(redirects),
                )
                redirects.append(
                    RedirectRecord(
                        source_url=current_url,
                        destination_url=destination or "",
                        status_code=response.status_code,
                        followed=followed,
                        note=note,
                    )
                )
                result.redirects = list(redirects)
                if not followed or not destination:
                    return result

                current_headers = self._redirect_headers(
                    current_headers, current_url, destination
                )
                current_url = destination
            finally:
                # Only headers and status are needed. Closing a streamed response
                # avoids downloading potentially large or sensitive bodies.
                response.close()

    def _can_retry(self, method: str, retries_used: int) -> bool:
        return method in RETRYABLE_METHODS and retries_used < self.max_retries

    def _retry_delay(self, retry_after: str | None, retry_index: int) -> float:
        delay: float | None = None
        if retry_after:
            try:
                delay = max(float(retry_after), 0.0)
            except ValueError:
                try:
                    retry_time = parsedate_to_datetime(retry_after)
                    if retry_time.tzinfo is None:
                        retry_time = retry_time.replace(tzinfo=timezone.utc)
                    delay = max(
                        (retry_time - datetime.now(timezone.utc)).total_seconds(),
                        0.0,
                    )
                except (TypeError, ValueError, OverflowError):
                    delay = None
        if delay is None:
            delay = self.retry_backoff * (2**retry_index)
        return min(delay, MAX_RETRY_DELAY_SECONDS)

    @staticmethod
    def _content_length(headers: Mapping[str, str]) -> int | None:
        value = headers.get("Content-Length")
        if value is None:
            return None
        try:
            parsed = int(value)
        except ValueError:
            return None
        return parsed if parsed >= 0 else None

    @staticmethod
    def _header_size(headers: Mapping[str, str]) -> int:
        # Approximate HTTP/1.x serialized response-header bytes. HTTP/2 and HTTP/3
        # compression differ, so this is explicitly a comparison metric.
        return (
            sum(
                len(str(name).encode("utf-8")) + len(str(value).encode("utf-8")) + 4
                for name, value in headers.items()
            )
            + 2
        )

    def _redirect_decision(
        self,
        method: str,
        source: str,
        location: str | None,
        status_code: int,
        redirect_count: int,
    ) -> tuple[str | None, bool, str]:
        if not location:
            return None, False, "redirect response did not include a Location header"
        destination = urljoin(source, location)
        try:
            parsed = urlsplit(destination)
            _ = parsed.port
        except ValueError:
            return destination, False, "redirect Location is not a valid URL"
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return destination, False, "redirect uses an unsupported or invalid URL"
        if parsed.username is not None or parsed.password is not None:
            return (
                destination,
                False,
                "redirect URL contains credentials and was blocked",
            )
        if not self.follow_redirects:
            return destination, False, "redirect following was not enabled"
        if redirect_count >= self.max_redirects:
            return destination, False, "maximum redirect count reached"
        if status_code == 303 and method not in {"GET", "HEAD"}:
            return (
                destination,
                False,
                "303 would change the request method, so method analysis stopped",
            )
        if not same_host(source, destination) and not self.allow_cross_host_redirects:
            return (
                destination,
                False,
                "redirect changed host; use --allow-cross-host-redirects to opt in",
            )
        return destination, True, "redirect followed with the same HTTP method"

    @staticmethod
    def _redirect_headers(
        headers: Mapping[str, str], source: str, destination: str
    ) -> dict[str, str]:
        if same_origin(source, destination):
            return dict(headers)
        # A host, scheme, or port change creates a new origin. Never forward
        # authentication or user-supplied headers to that origin.
        return {
            name: value
            for name, value in headers.items()
            if name.lower() in BASE_HEADER_NAMES
        }


def default_port(url: str) -> int | None:
    parsed = urlsplit(url)
    if parsed.port is not None:
        return parsed.port
    if parsed.scheme.lower() == "http":
        return 80
    if parsed.scheme.lower() == "https":
        return 443
    return None


def same_host(first: str, second: str) -> bool:
    return (urlsplit(first).hostname or "").lower() == (
        urlsplit(second).hostname or ""
    ).lower()


def same_origin(first: str, second: str) -> bool:
    first_parts = urlsplit(first)
    second_parts = urlsplit(second)
    return (
        first_parts.scheme.lower(),
        (first_parts.hostname or "").lower(),
        default_port(first),
    ) == (
        second_parts.scheme.lower(),
        (second_parts.hostname or "").lower(),
        default_port(second),
    )


def format_request_error(exc: RequestException, secrets: Sequence[str]) -> str:
    """Return a credential-safe, user-readable request error."""
    if isinstance(exc, SSLError):
        category = "TLS certificate verification failed"
    elif isinstance(exc, ProxyError):
        category = "proxy connection failed"
    elif isinstance(exc, Timeout):
        category = "request timed out"
    elif isinstance(exc, ConnectionError):
        category = "connection failed"
    elif isinstance(exc, (InvalidURL, InvalidSchema)):
        category = "invalid or unsupported URL"
    else:
        category = "request failed"
    detail = redact_secrets(exc, secrets)
    return f"{category}: {detail}" if detail else category
