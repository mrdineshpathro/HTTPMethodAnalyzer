"""Typed data models shared by scanning, analysis, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RedirectRecord:
    source_url: str
    destination_url: str
    status_code: int
    followed: bool
    note: str


@dataclass
class HTTPResult:
    method: str
    requested_url: str
    final_url: str
    status_code: int
    reason: str
    headers: dict[str, str]
    request_type: str = "OPTIONS_ANALYSIS"
    attempt: int = 1
    duration_ms: float = 0.0
    auth_context: str = "none"
    retries_used: int = 0
    retry_statuses: list[int] = field(default_factory=list)
    retry_delays: list[float] = field(default_factory=list)
    declared_body_size: int | None = None
    response_header_size: int = 0
    redirects: list[RedirectRecord] = field(default_factory=list)


@dataclass
class RequestRecord:
    request_type: str
    method: str
    url: str
    attempt: int
    auth_context: str
    status_code: int | None = None
    duration_ms: float | None = None
    retries_used: int = 0
    retry_statuses: list[int] = field(default_factory=list)
    retry_delays: list[float] = field(default_factory=list)
    declared_body_size: int | None = None
    response_header_size: int | None = None
    relevant_headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None


@dataclass
class MethodFinding:
    method: str
    classification: str
    group: str
    explanation: str
    sources: list[str]


@dataclass
class AnalysisNote:
    check_id: str
    group: str
    title: str
    description: str


@dataclass
class VerificationResult:
    method: str
    outcome: str
    status_code: int | None
    final_url: str | None
    interpretation: str
    error: str | None = None
    redirects: list[RedirectRecord] = field(default_factory=list)


@dataclass
class ConsistencyAnalysis:
    request_type: str
    attempt_count: int
    successful_attempts: int
    consistent: bool | None
    observed_statuses: list[int]
    inconsistent_fields: list[str]
    group: str
    confidence_note: str
    recommendation: str


@dataclass
class CorsAnalysis:
    origin: str
    requested_method: str
    status_code: int | None
    allow_origin: str
    allow_methods: list[str]
    allow_credentials: str
    vary: list[str]
    origin_result: str
    method_listed: bool
    group: str
    observations: list[str]
    confidence_note: str
    recommendation: str


@dataclass
class AuthComparison:
    authenticated_status: int | None
    anonymous_status: int | None
    methods_only_authenticated: list[str]
    methods_only_anonymous: list[str]
    relevant_headers_differ: list[str]
    group: str
    observations: list[str]
    confidence_note: str
    recommendation: str


@dataclass
class OpenAPIComparison:
    target: str
    specification_path: str
    request_path: str
    documented_methods: list[str]
    advertised_methods: list[str]
    documented_not_advertised: list[str]
    advertised_not_documented: list[str]
    group: str
    observation: str
    confidence_note: str
    recommendation: str

    @property
    def discrepancy(self) -> bool:
        return bool(self.documented_not_advertised or self.advertised_not_documented)


@dataclass
class CustomMethodAnalysis:
    method: str
    recognized: bool
    classification: str
    group: str
    advertised: bool
    active_outcome: str
    status_code: int | None
    explanation: str
    interpretation: str


@dataclass
class FingerprintObservation:
    category: str
    indicator: str
    evidence: str
    confidence: str


@dataclass
class FingerprintAnalysis:
    statuses: list[int]
    declared_body_sizes: list[int]
    response_header_sizes: list[int]
    timing_min_ms: float | None
    timing_max_ms: float | None
    selected_headers: dict[str, list[str]]
    varying_fields: list[str]
    observations: list[FingerprintObservation]
    group: str
    confidence_note: str
    recommendation: str


@dataclass
class TargetScanResult:
    target: str
    started_at: str
    completed_at: str
    options_response: HTTPResult | None = None
    options_attempts: list[HTTPResult] = field(default_factory=list)
    request_records: list[RequestRecord] = field(default_factory=list)
    findings: list[MethodFinding] = field(default_factory=list)
    analysis_notes: list[AnalysisNote] = field(default_factory=list)
    consistency: list[ConsistencyAnalysis] = field(default_factory=list)
    cors: CorsAnalysis | None = None
    auth_comparison: AuthComparison | None = None
    openapi_comparisons: list[OpenAPIComparison] = field(default_factory=list)
    custom_methods: list[CustomMethodAnalysis] = field(default_factory=list)
    fingerprint: FingerprintAnalysis | None = None
    verification: list[VerificationResult] = field(default_factory=list)
    error: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.options_response is not None and self.error is None


@dataclass
class ScanConfig:
    headers: dict[str, str]
    timeout: float
    verify_tls: bool | str
    proxies: dict[str, str] | None
    follow_redirects: bool
    allow_cross_host_redirects: bool
    max_redirects: int
    verification_methods: list[str]
    repeat_count: int = 1
    cors_origin: str | None = None
    cors_method: str | None = None
    compare_auth: bool = False
    custom_methods: list[str] = field(default_factory=list)
    verify_custom_methods: bool = False
    allow_unknown_method_verification: bool = False
    max_retries: int = 0
    retry_backoff: float = 0.5


@dataclass
class BaselineDiff:
    target: str
    baseline_present: bool
    current_present: bool
    status_before: int | None
    status_after: int | None
    baseline_scan_succeeded: bool | None = None
    current_scan_succeeded: bool | None = None
    comparison_note: str = ""
    methods_appeared: list[str] = field(default_factory=list)
    methods_disappeared: list[str] = field(default_factory=list)
    headers_appeared: list[str] = field(default_factory=list)
    headers_disappeared: list[str] = field(default_factory=list)
    allow_methods_appeared: list[str] = field(default_factory=list)
    allow_methods_disappeared: list[str] = field(default_factory=list)
    cors_methods_appeared: list[str] = field(default_factory=list)
    cors_methods_disappeared: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return any(
            (
                self.baseline_present != self.current_present,
                self.baseline_scan_succeeded != self.current_scan_succeeded,
                self.status_before != self.status_after,
                self.methods_appeared,
                self.methods_disappeared,
                self.headers_appeared,
                self.headers_disappeared,
                self.allow_methods_appeared,
                self.allow_methods_disappeared,
                self.cors_methods_appeared,
                self.cors_methods_disappeared,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "baseline_present": self.baseline_present,
            "current_present": self.current_present,
            "changed": self.changed,
            "status_before": self.status_before,
            "status_after": self.status_after,
            "baseline_scan_succeeded": self.baseline_scan_succeeded,
            "current_scan_succeeded": self.current_scan_succeeded,
            "comparison_note": self.comparison_note,
            "methods_appeared": self.methods_appeared,
            "methods_disappeared": self.methods_disappeared,
            "headers_appeared": self.headers_appeared,
            "headers_disappeared": self.headers_disappeared,
            "allow_methods_appeared": self.allow_methods_appeared,
            "allow_methods_disappeared": self.allow_methods_disappeared,
            "cors_methods_appeared": self.cors_methods_appeared,
            "cors_methods_disappeared": self.cors_methods_disappeared,
        }
