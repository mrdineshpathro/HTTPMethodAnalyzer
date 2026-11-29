"""Single-target and conservative concurrent scan orchestration."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import requests
from requests.exceptions import RequestException

from .analysis import (
    analyze_response,
    assess_method,
    collect_advertised_methods,
    get_header,
    verification_interpretation,
)
from .constants import (
    ACTIVE_BLOCKED_METHODS,
    RECOGNIZED_METHODS,
    RELEVANT_RESPONSE_HEADERS,
    SAFE_VERIFY_METHODS,
    SENSITIVE_HEADERS,
)
from .extended_analysis import (
    analyze_auth_comparison,
    analyze_consistency,
    analyze_cors,
)
from .fingerprinting import analyze_fingerprint
from .models import (
    CustomMethodAnalysis,
    HTTPResult,
    RequestRecord,
    ScanConfig,
    TargetScanResult,
    VerificationResult,
)
from .security import redact_url
from .transport import RateLimiter, RequestEngine, format_request_error

logger = logging.getLogger(__name__)
ProgressCallback = Callable[[int, int, str, bool], None]


class ScanCancelled(RuntimeError):
    """Internal cooperative cancellation signal for worker threads."""


class ScanInterrupted(KeyboardInterrupt):
    """Carries results completed before a user interruption."""

    def __init__(self, completed_results: list[TargetScanResult]) -> None:
        super().__init__("scan interrupted")
        self.completed_results = completed_results


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def request_record(result: HTTPResult) -> RequestRecord:
    return RequestRecord(
        request_type=result.request_type,
        method=result.method,
        url=result.final_url,
        attempt=result.attempt,
        auth_context=result.auth_context,
        status_code=result.status_code,
        duration_ms=result.duration_ms,
        retries_used=result.retries_used,
        retry_statuses=list(result.retry_statuses),
        retry_delays=list(result.retry_delays),
        declared_body_size=result.declared_body_size,
        response_header_size=result.response_header_size,
        relevant_headers={
            header: get_header(result.headers, header) or ""
            for header in RELEVANT_RESPONSE_HEADERS
            if get_header(result.headers, header) is not None
        },
    )


class Scanner:
    """Scan supplied targets only; no discovery or target expansion is performed."""

    def __init__(
        self, config: ScanConfig, rate_limiter: RateLimiter, secrets: Sequence[str]
    ) -> None:
        self.config = config
        self.rate_limiter = rate_limiter
        self.secrets = list(secrets)
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    def _check_cancelled(self) -> None:
        if self._cancel_event.is_set():
            raise ScanCancelled("scan cancelled")

    def scan_target(self, target: str) -> TargetScanResult:
        self._check_cancelled()
        started_at = utc_now()
        result = TargetScanResult(
            target=target,
            started_at=started_at,
            completed_at=started_at,
        )
        logger.info("Starting authorized target: %s", redact_url(target, self.secrets))
        with requests.Session() as session:
            # Do not import environment proxies, netrc credentials, or hidden
            # target expansion. All network configuration is explicit.
            session.trust_env = False
            engine = RequestEngine(
                session=session,
                headers=self.config.headers,
                timeout=self.config.timeout,
                verify=self.config.verify_tls,
                proxies=self.config.proxies,
                rate_limiter=self.rate_limiter,
                follow_redirects=self.config.follow_redirects,
                allow_cross_host_redirects=self.config.allow_cross_host_redirects,
                max_redirects=self.config.max_redirects,
                max_retries=self.config.max_retries,
                retry_backoff=self.config.retry_backoff,
            )
            self._scan_options(engine, target, result)
            if result.options_response:
                result.findings, result.analysis_notes = analyze_response(
                    result.options_response.headers
                )
                if self.config.cors_origin and self.config.cors_method:
                    self._scan_cors(engine, target, result)
                if self.config.compare_auth:
                    self._scan_auth_comparison(engine, target, result)
                result.custom_methods = self._analyze_custom_methods(
                    engine, target, result
                )
                result.verification = self._verify(engine, target, result)
                result.fingerprint = analyze_fingerprint(result.request_records)

        result.completed_at = utc_now()
        logger.info(
            "Completed target %s (success=%s)",
            redact_url(target, self.secrets),
            result.succeeded,
        )
        return result

    def _scan_options(
        self, engine: RequestEngine, target: str, result: TargetScanResult
    ) -> None:
        errors = 0
        error_messages: list[str] = []
        auth_context = (
            "authenticated"
            if any(name.lower() in SENSITIVE_HEADERS for name in self.config.headers)
            else "none"
        )
        for attempt in range(1, self.config.repeat_count + 1):
            self._check_cancelled()
            try:
                response = engine.request(
                    "OPTIONS",
                    target,
                    request_type="OPTIONS_ANALYSIS",
                    attempt=attempt,
                    auth_context=auth_context,
                )
            except RequestException as exc:
                errors += 1
                message = format_request_error(exc, self.secrets)
                error_messages.append(message)
                result.request_records.append(
                    RequestRecord(
                        request_type="OPTIONS_ANALYSIS",
                        method="OPTIONS",
                        url=target,
                        attempt=attempt,
                        auth_context=auth_context,
                        error=message,
                    )
                )
            else:
                result.options_attempts.append(response)
                result.request_records.append(request_record(response))
        result.consistency.append(
            analyze_consistency(
                "OPTIONS_ANALYSIS",
                result.options_attempts,
                self.config.repeat_count,
                errors,
            )
        )
        if result.options_attempts:
            result.options_response = result.options_attempts[0]
        else:
            result.error = "all OPTIONS analysis attempts failed: " + (
                error_messages[0] if error_messages else "no response"
            )
            logger.warning(
                "OPTIONS failed for %s: %s",
                redact_url(target, self.secrets),
                result.error,
            )

    def _scan_cors(
        self, engine: RequestEngine, target: str, result: TargetScanResult
    ) -> None:
        attempts: list[HTTPResult] = []
        errors = 0
        for attempt in range(1, self.config.repeat_count + 1):
            self._check_cancelled()
            try:
                response = engine.request(
                    "OPTIONS",
                    target,
                    request_type="CORS_PREFLIGHT",
                    attempt=attempt,
                    auth_context="anonymous-preflight",
                    baseline_headers_only=True,
                    extra_headers={
                        "Origin": self.config.cors_origin or "",
                        "Access-Control-Request-Method": self.config.cors_method or "",
                    },
                )
            except RequestException as exc:
                errors += 1
                result.request_records.append(
                    RequestRecord(
                        request_type="CORS_PREFLIGHT",
                        method="OPTIONS",
                        url=target,
                        attempt=attempt,
                        auth_context="anonymous-preflight",
                        error=format_request_error(exc, self.secrets),
                    )
                )
            else:
                attempts.append(response)
                result.request_records.append(request_record(response))
        result.cors = analyze_cors(
            attempts,
            self.config.cors_origin or "",
            self.config.cors_method or "",
        )
        result.consistency.append(
            analyze_consistency(
                "CORS_PREFLIGHT", attempts, self.config.repeat_count, errors
            )
        )

    def _scan_auth_comparison(
        self, engine: RequestEngine, target: str, result: TargetScanResult
    ) -> None:
        anonymous_attempts: list[HTTPResult] = []
        errors = 0
        for attempt in range(1, self.config.repeat_count + 1):
            self._check_cancelled()
            try:
                response = engine.request(
                    "OPTIONS",
                    target,
                    request_type="AUTH_COMPARISON_ANONYMOUS",
                    attempt=attempt,
                    auth_context="anonymous",
                    strip_sensitive_headers=True,
                )
            except RequestException as exc:
                errors += 1
                result.request_records.append(
                    RequestRecord(
                        request_type="AUTH_COMPARISON_ANONYMOUS",
                        method="OPTIONS",
                        url=target,
                        attempt=attempt,
                        auth_context="anonymous",
                        error=format_request_error(exc, self.secrets),
                    )
                )
            else:
                anonymous_attempts.append(response)
                result.request_records.append(request_record(response))
        result.auth_comparison = analyze_auth_comparison(
            result.options_attempts, anonymous_attempts
        )
        result.consistency.append(
            analyze_consistency(
                "AUTH_COMPARISON_ANONYMOUS",
                anonymous_attempts,
                self.config.repeat_count,
                errors,
            )
        )

    def _analyze_custom_methods(
        self, engine: RequestEngine, target: str, target_result: TargetScanResult
    ) -> list[CustomMethodAnalysis]:
        advertised = set(
            collect_advertised_methods(target_result.options_response.headers)[0]
            if target_result.options_response
            else []
        )
        analyses: list[CustomMethodAnalysis] = []
        auth_context = (
            "authenticated"
            if any(name.lower() in SENSITIVE_HEADERS for name in self.config.headers)
            else "none"
        )
        for method in self.config.custom_methods:
            self._check_cancelled()
            assessment = assess_method(method)
            recognized = method in RECOGNIZED_METHODS
            active_outcome = "NOT SENT"
            status_code: int | None = None
            interpretation = (
                "Analysis only. Use --verify-custom-methods for an explicit bodyless "
                "check; state-changing methods remain blocked."
            )
            if self.config.verify_custom_methods:
                if method in ACTIVE_BLOCKED_METHODS:
                    active_outcome = "BLOCKED"
                    interpretation = (
                        "Not sent because this method is known to be potentially "
                        "state-changing or tunneling."
                    )
                elif (
                    not recognized and not self.config.allow_unknown_method_verification
                ):
                    active_outcome = "BLOCKED"
                    interpretation = (
                        "Not sent because the method's semantics are unknown. Add the "
                        "second explicit --allow-unknown-method-verification opt-in only "
                        "after confirming that it is non-state-changing."
                    )
                else:
                    try:
                        response = engine.request(
                            method,
                            target,
                            request_type="CUSTOM_METHOD_VERIFICATION",
                            auth_context=auth_context,
                        )
                    except RequestException as exc:
                        active_outcome = "ERROR"
                        error = format_request_error(exc, self.secrets)
                        interpretation = (
                            "The explicit custom-method request failed, so support cannot "
                            f"be determined: {error}"
                        )
                        target_result.request_records.append(
                            RequestRecord(
                                request_type="CUSTOM_METHOD_VERIFICATION",
                                method=method,
                                url=target,
                                attempt=1,
                                auth_context=auth_context,
                                error=error,
                            )
                        )
                    else:
                        active_outcome = "RESPONSE"
                        status_code = response.status_code
                        interpretation = verification_interpretation(
                            method, response.status_code
                        )
                        target_result.request_records.append(request_record(response))
            analyses.append(
                CustomMethodAnalysis(
                    method=method,
                    recognized=recognized,
                    classification=assessment.classification,
                    group=assessment.group,
                    advertised=method in advertised,
                    active_outcome=active_outcome,
                    status_code=status_code,
                    explanation=assessment.detail,
                    interpretation=interpretation,
                )
            )
        return analyses

    def _verify(
        self, engine: RequestEngine, target: str, target_result: TargetScanResult
    ) -> list[VerificationResult]:
        results: list[VerificationResult] = []
        auth_context = (
            "authenticated"
            if any(name.lower() in SENSITIVE_HEADERS for name in self.config.headers)
            else "none"
        )
        for method in self.config.verification_methods:
            self._check_cancelled()
            if method not in SAFE_VERIFY_METHODS:
                results.append(
                    VerificationResult(
                        method=method,
                        outcome="BLOCKED",
                        status_code=None,
                        final_url=None,
                        interpretation=(
                            "Not sent. Verification is restricted to GET, HEAD, "
                            "OPTIONS, PROPFIND, and TRACE; potentially state-changing "
                            "or unknown methods are never actively tested."
                        ),
                    )
                )
                continue
            try:
                response = engine.request(
                    method,
                    target,
                    request_type="METHOD_VERIFICATION",
                    auth_context=auth_context,
                )
            except RequestException as exc:
                error = format_request_error(exc, self.secrets)
                target_result.request_records.append(
                    RequestRecord(
                        request_type="METHOD_VERIFICATION",
                        method=method,
                        url=target,
                        attempt=1,
                        auth_context=auth_context,
                        error=error,
                    )
                )
                results.append(
                    VerificationResult(
                        method=method,
                        outcome="ERROR",
                        status_code=None,
                        final_url=None,
                        interpretation=(
                            "No verification conclusion can be drawn because the "
                            "request failed."
                        ),
                        error=error,
                    )
                )
                continue
            target_result.request_records.append(request_record(response))
            results.append(
                VerificationResult(
                    method=method,
                    outcome="RESPONSE",
                    status_code=response.status_code,
                    final_url=response.final_url,
                    interpretation=verification_interpretation(
                        method, response.status_code
                    ),
                    redirects=response.redirects,
                )
            )
        return results


def scan_targets(
    targets: Sequence[str],
    scanner: Scanner,
    concurrency: int,
    progress: ProgressCallback | None = None,
) -> list[TargetScanResult]:
    """Scan only supplied targets, preserving input order in returned results."""
    total = len(targets)
    ordered: list[TargetScanResult | None] = [None] * total
    executor = ThreadPoolExecutor(
        max_workers=concurrency, thread_name_prefix="hma-scan"
    )
    future_to_index = {
        executor.submit(scanner.scan_target, target): index
        for index, target in enumerate(targets)
    }
    try:
        for completed, future in enumerate(as_completed(future_to_index), start=1):
            index = future_to_index[future]
            target = targets[index]
            try:
                target_result = future.result()
            except ScanCancelled:
                continue
            except Exception as exc:  # pragma: no cover - defensive worker boundary
                logger.exception("Unexpected worker failure")
                timestamp = utc_now()
                target_result = TargetScanResult(
                    target=target,
                    started_at=timestamp,
                    completed_at=timestamp,
                    error=f"unexpected scanner error: {type(exc).__name__}",
                )
            ordered[index] = target_result
            if progress:
                progress(completed, total, target, target_result.succeeded)
    except KeyboardInterrupt as exc:
        scanner.cancel()
        for future in future_to_index:
            future.cancel()
        # Let in-flight requests finish within their configured timeout, then
        # preserve every target that completed before cooperative cancellation.
        executor.shutdown(wait=True)
        for future, index in future_to_index.items():
            if ordered[index] is not None or future.cancelled() or not future.done():
                continue
            worker_error = future.exception()
            if worker_error is None:
                ordered[index] = future.result()
            elif not isinstance(worker_error, ScanCancelled):
                logger.debug(
                    "Worker ended during interruption: %s",
                    type(worker_error).__name__,
                )
        completed_results = [result for result in ordered if result is not None]
        raise ScanInterrupted(completed_results) from exc
    else:
        executor.shutdown(wait=True)
    return [result for result in ordered if result is not None]
