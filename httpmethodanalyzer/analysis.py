"""Pure parsing, classification, and interpretation logic."""

from __future__ import annotations

from collections.abc import Mapping
from typing import NamedTuple

from .constants import (
    COMMON_METHODS,
    METHOD_HEADERS,
    METHOD_TOKEN,
    RISKY_METHODS,
    WEBDAV_METHODS,
)
from .models import AnalysisNote, MethodFinding


class MethodAssessment(NamedTuple):
    classification: str
    group: str
    detail: str


def get_header(headers: Mapping[str, str], wanted_name: str) -> str | None:
    """Read a header from normal or case-insensitive mappings."""
    direct = headers.get(wanted_name)
    if direct is not None:
        return direct
    wanted_lower = wanted_name.lower()
    for name, value in headers.items():
        if name.lower() == wanted_lower:
            return value
    return None


def parse_method_header(value: str | None) -> list[str]:
    """Parse a comma-separated method header, preserving order and uniqueness."""
    if not value:
        return []
    methods: list[str] = []
    seen: set[str] = set()
    for item in value.split(","):
        method = item.strip().upper()
        if method and METHOD_TOKEN.fullmatch(method) and method not in seen:
            methods.append(method)
            seen.add(method)
    return methods


def collect_advertised_methods(
    headers: Mapping[str, str],
) -> tuple[list[str], dict[str, list[str]]]:
    """Collect methods and identify every header that advertised each one."""
    methods: list[str] = []
    sources: dict[str, list[str]] = {}
    for header_name in METHOD_HEADERS:
        for method in parse_method_header(get_header(headers, header_name)):
            if method not in sources:
                methods.append(method)
                sources[method] = []
            sources[method].append(header_name)
    return methods, sources


def assess_method(method: str) -> MethodAssessment:
    """Classify capability without claiming that advertisement is a vulnerability."""
    if method in RISKY_METHODS:
        return MethodAssessment(
            "POTENTIALLY RISKY", "POTENTIALLY RISKY", RISKY_METHODS[method]
        )
    if method in WEBDAV_METHODS:
        return MethodAssessment(
            "WEBDAV",
            "REVIEW RECOMMENDED",
            "is WebDAV-related and may expose metadata or operate on remote resources",
        )
    if method in COMMON_METHODS:
        return MethodAssessment(
            "COMMON", "INFORMATIONAL", "is commonly used in normal HTTP traffic"
        )
    return MethodAssessment(
        "UNUSUAL",
        "REVIEW RECOMMENDED",
        "is not a common baseline method; review why this endpoint advertises it",
    )


def analyze_response(
    headers: Mapping[str, str],
) -> tuple[list[MethodFinding], list[AnalysisNote]]:
    """Analyze advertised methods and the semantic difference between the headers."""
    methods, sources = collect_advertised_methods(headers)
    findings: list[MethodFinding] = []
    for method in methods:
        assessment = assess_method(method)
        findings.append(
            MethodFinding(
                method=method,
                classification=assessment.classification,
                group=assessment.group,
                explanation=assessment.detail,
                sources=sources[method],
            )
        )

    notes = [
        AnalysisNote(
            check_id="header-semantics",
            group="INFORMATIONAL",
            title="Server advertisement and CORS permissions are different signals",
            description=(
                "Allow describes methods the responder advertises for the requested "
                "resource. Access-Control-Allow-Methods describes methods a browser "
                "may use in a matching cross-origin context; it neither enables a "
                "method nor controls non-browser clients by itself."
            ),
        )
    ]
    allow = set(parse_method_header(get_header(headers, "Allow")))
    cors = set(parse_method_header(get_header(headers, "Access-Control-Allow-Methods")))

    if allow and cors and allow != cors:
        only_allow = sorted(allow - cors)
        only_cors = sorted(cors - allow)
        parts: list[str] = []
        if only_allow:
            parts.append("Only Allow advertised: " + ", ".join(only_allow) + ".")
        if only_cors:
            parts.append(
                "Only Access-Control-Allow-Methods advertised: "
                + ", ".join(only_cors)
                + "."
            )
        parts.append(
            "This discrepancy may be intentional because endpoint capability and "
            "browser CORS policy are different contexts; review the configuration."
        )
        notes.append(
            AnalysisNote(
                check_id="advertisement-discrepancy",
                group="REVIEW RECOMMENDED",
                title="Advertised method headers differ",
                description=" ".join(parts),
            )
        )
    elif allow and cors:
        notes.append(
            AnalysisNote(
                check_id="advertisement-consistency",
                group="INFORMATIONAL",
                title="Advertised method sets match",
                description=(
                    "Both inspected headers list the same concrete methods, although "
                    "their semantics remain different."
                ),
            )
        )
    elif allow:
        notes.append(
            AnalysisNote(
                check_id="cors-header-missing",
                group="INFORMATIONAL",
                title="No CORS method permission header was returned",
                description=(
                    "Allow advertised endpoint methods, while "
                    "Access-Control-Allow-Methods was absent. This does not by itself "
                    "indicate a CORS problem or that cross-origin access is denied in "
                    "every request context."
                ),
            )
        )
    elif cors:
        notes.append(
            AnalysisNote(
                check_id="allow-header-missing",
                group="REVIEW RECOMMENDED",
                title="CORS methods were returned without Allow",
                description=(
                    "The response included browser CORS method permissions but no "
                    "Allow header. OPTIONS responses can be incomplete or generated "
                    "by a different intermediary, so capability remains uncertain."
                ),
            )
        )
    else:
        notes.append(
            AnalysisNote(
                check_id="method-headers-missing",
                group="REVIEW RECOMMENDED",
                title="No concrete advertised methods were found",
                description=(
                    "Neither inspected header provided concrete methods. Missing "
                    "headers do not prove that the endpoint supports no methods."
                ),
            )
        )
    return findings, notes


def verification_interpretation(method: str, status: int) -> str:
    """Explain what a verification status can and cannot establish."""
    caveat = "Status codes alone cannot conclusively confirm method support."
    if status == 405:
        return (
            "The endpoint rejected this method with 405. Routing, authentication, "
            f"or intermediaries can still affect the result. {caveat}"
        )
    if status == 501:
        return f"The responder reported that the method is not implemented. {caveat}"
    if status in {401, 403}:
        return (
            "Access control rejected the request. This does not establish whether the "
            f"method works with different authorization. {caveat}"
        )
    if status == 404:
        return (
            "No matching resource was reported. This is inconclusive about server-wide "
            f"method support. {caveat}"
        )
    if status in {400, 409, 415, 422}:
        return (
            "The request was rejected as invalid or incomplete. The method may require "
            f"preconditions that this safe, bodyless check omits. {caveat}"
        )
    if 300 <= status < 400:
        return (
            "The server returned a redirect. This confirms only redirect behavior, not "
            f"method functionality at the destination. {caveat}"
        )
    if method == "PROPFIND" and status == 207:
        return (
            "207 Multi-Status strongly suggests WebDAV handling at this URL, but it "
            "does not prove unauthorized access or a vulnerability. The response body "
            f"was not downloaded. {caveat}"
        )
    if 200 <= status < 300:
        return (
            "The server returned a successful status to the bodyless request. A generic "
            "handler could produce the same response, and this does not prove useful or "
            f"unauthorized functionality. {caveat}"
        )
    return (
        f"The server returned HTTP {status}; server and intermediary behavior makes this "
        f"result inconclusive. {caveat}"
    )
