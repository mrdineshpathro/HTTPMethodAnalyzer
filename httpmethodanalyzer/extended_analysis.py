"""CORS, authentication, and repeatability analysis."""

from __future__ import annotations

from collections.abc import Sequence

from .analysis import collect_advertised_methods, get_header, parse_method_header
from .constants import METHOD_HEADERS, RELEVANT_RESPONSE_HEADERS
from .models import AuthComparison, ConsistencyAnalysis, CorsAnalysis, HTTPResult


def analyze_consistency(
    request_type: str,
    attempts: Sequence[HTTPResult],
    expected_count: int,
    error_count: int,
) -> ConsistencyAnalysis:
    """Compare repeated statuses and relevant headers without overclaiming stability."""
    statuses = sorted({attempt.status_code for attempt in attempts})
    inconsistent_fields: list[str] = []
    if len(statuses) > 1:
        inconsistent_fields.append("response status")
    for header in RELEVANT_RESPONSE_HEADERS:
        raw_values = [get_header(attempt.headers, header) or "" for attempt in attempts]
        if header in METHOD_HEADERS:
            values = {tuple(sorted(parse_method_header(value))) for value in raw_values}
        elif header == "Vary":
            values = {
                tuple(
                    sorted(
                        part.strip().lower()
                        for part in value.split(",")
                        if part.strip()
                    )
                )
                for value in raw_values
            }
        else:
            values = set(raw_values)
        if len(values) > 1:
            inconsistent_fields.append(header)
    if error_count:
        inconsistent_fields.append("request success/error outcome")

    if expected_count <= 1:
        return ConsistencyAnalysis(
            request_type=request_type,
            attempt_count=expected_count,
            successful_attempts=len(attempts),
            consistent=None,
            observed_statuses=statuses,
            inconsistent_fields=[],
            group="INFORMATIONAL",
            confidence_note=(
                "Only one check was requested, so temporal consistency was not measured."
            ),
            recommendation=(
                "Use --repeat conservatively when repeated observations are needed."
            ),
        )

    consistent = not inconsistent_fields and len(attempts) == expected_count
    if consistent:
        confidence = (
            f"All {expected_count} checks returned the same status and relevant header "
            "values. This improves reproducibility but does not guarantee future stability."
        )
        recommendation = "Retain timestamps and compare again after controlled configuration changes."
        group = "INFORMATIONAL"
    else:
        confidence = (
            f"Variation was observed across {expected_count} requested checks. Load "
            "balancing, caching, authentication, deployment changes, or intermediaries "
            "may explain it."
        )
        recommendation = (
            "Review the individual request records and repeat manually against known "
            "backend instances before drawing a security conclusion."
        )
        group = "REVIEW RECOMMENDED"
    return ConsistencyAnalysis(
        request_type=request_type,
        attempt_count=expected_count,
        successful_attempts=len(attempts),
        consistent=consistent,
        observed_statuses=statuses,
        inconsistent_fields=inconsistent_fields,
        group=group,
        confidence_note=confidence,
        recommendation=recommendation,
    )


def analyze_cors(
    attempts: Sequence[HTTPResult],
    origin: str,
    requested_method: str,
) -> CorsAnalysis:
    """Interpret one explicit CORS preflight context conservatively."""
    if not attempts:
        return CorsAnalysis(
            origin=origin,
            requested_method=requested_method,
            status_code=None,
            allow_origin="",
            allow_methods=[],
            allow_credentials="",
            vary=[],
            origin_result="NO RESPONSE",
            method_listed=False,
            group="REVIEW RECOMMENDED",
            observations=["No CORS preflight response was received."],
            confidence_note="No CORS policy conclusion can be drawn without a response.",
            recommendation="Review connectivity and repeat only within authorized scope.",
        )

    response = attempts[0]
    allow_origin = (
        get_header(response.headers, "Access-Control-Allow-Origin") or ""
    ).strip()
    allow_methods = parse_method_header(
        get_header(response.headers, "Access-Control-Allow-Methods")
    )
    allow_credentials = (
        get_header(response.headers, "Access-Control-Allow-Credentials") or ""
    ).strip()
    vary = [
        value.strip()
        for value in (get_header(response.headers, "Vary") or "").split(",")
        if value.strip()
    ]
    observations: list[str] = []
    review = False

    if not allow_origin:
        origin_result = "NOT ADVERTISED"
        observations.append(
            "Access-Control-Allow-Origin was absent, so this response did not grant "
            "the supplied origin browser access."
        )
    elif allow_origin == "*":
        origin_result = "WILDCARD"
        review = True
        observations.append(
            "A wildcard origin permits non-credentialed browser reads from any origin "
            "when the rest of the CORS exchange succeeds."
        )
    elif allow_origin == origin:
        origin_result = "EXACT MATCH"
        observations.append(
            "Access-Control-Allow-Origin exactly matched the supplied origin for this "
            "single request. This does not establish that arbitrary origins are reflected."
        )
    else:
        origin_result = "DIFFERENT ORIGIN"
        observations.append(
            "Access-Control-Allow-Origin did not match the supplied origin, so a "
            "conforming browser would not grant that origin response access."
        )

    method_listed = requested_method in allow_methods
    if method_listed:
        observations.append(
            f"Access-Control-Allow-Methods listed {requested_method} for this preflight context."
        )
    else:
        observations.append(
            f"Access-Control-Allow-Methods did not list {requested_method}; the minimal "
            "preflight did not advertise browser permission for that method."
        )

    credentials_true = allow_credentials.lower() == "true"
    if credentials_true:
        observations.append(
            "Access-Control-Allow-Credentials was true. Exploitability would still "
            "require a permitted origin, browser-sent credentials, and a sensitive "
            "readable response."
        )
        if origin_result == "EXACT MATCH":
            review = True
    if credentials_true and allow_origin == "*":
        observations.append(
            "Wildcard origin with credentials is not accepted for credentialed reads by "
            "conforming browsers; it is a configuration observation, not proof of access."
        )

    if origin_result == "EXACT MATCH" and not any(
        value.lower() == "origin" for value in vary
    ):
        review = True
        observations.append(
            "Vary did not include Origin. If responses vary dynamically by Origin, shared "
            "cache behavior should be reviewed manually."
        )

    return CorsAnalysis(
        origin=origin,
        requested_method=requested_method,
        status_code=response.status_code,
        allow_origin=allow_origin,
        allow_methods=allow_methods,
        allow_credentials=allow_credentials,
        vary=vary,
        origin_result=origin_result,
        method_listed=method_listed,
        group="REVIEW RECOMMENDED" if review else "INFORMATIONAL",
        observations=observations,
        confidence_note=(
            "This is one supplied Origin, method, URL, and header context. CORS behavior "
            "can vary by route, origin, authentication, requested headers, and cache."
        ),
        recommendation=(
            "Manually verify whether a permitted web origin can read sensitive data with "
            "the intended browser credentials before treating the observation as a security issue."
        ),
    )


def analyze_auth_comparison(
    authenticated: Sequence[HTTPResult], anonymous: Sequence[HTTPResult]
) -> AuthComparison:
    """Compare supplied-token and anonymous OPTIONS observations without bypass attempts."""
    auth_response = authenticated[0] if authenticated else None
    anonymous_response = anonymous[0] if anonymous else None
    auth_methods = (
        set(collect_advertised_methods(auth_response.headers)[0])
        if auth_response
        else set()
    )
    anonymous_methods = (
        set(collect_advertised_methods(anonymous_response.headers)[0])
        if anonymous_response
        else set()
    )
    differing_headers: list[str] = []
    if auth_response and anonymous_response:
        for header in RELEVANT_RESPONSE_HEADERS:
            if (get_header(auth_response.headers, header) or "") != (
                get_header(anonymous_response.headers, header) or ""
            ):
                differing_headers.append(header)

    observations: list[str] = []
    auth_status = auth_response.status_code if auth_response else None
    anonymous_status = anonymous_response.status_code if anonymous_response else None
    if auth_status != anonymous_status:
        observations.append(
            f"Authenticated and anonymous OPTIONS statuses differed: {auth_status} versus "
            f"{anonymous_status}. This shows response variation, not an authentication bypass."
        )
    else:
        observations.append(
            "Authenticated and anonymous OPTIONS statuses matched. OPTIONS may be public "
            "or handled generically, so this does not prove protected operations are anonymous."
        )
    only_auth = sorted(auth_methods - anonymous_methods)
    only_anonymous = sorted(anonymous_methods - auth_methods)
    if only_auth:
        observations.append(
            "Methods advertised only with the supplied token: "
            + ", ".join(only_auth)
            + "."
        )
    if only_anonymous:
        observations.append(
            "Methods advertised only without the token: "
            + ", ".join(only_anonymous)
            + ". Review manually; generic or intermediary responses can cause this."
        )
    if differing_headers:
        observations.append(
            "Relevant response headers differed: " + ", ".join(differing_headers) + "."
        )
    changed = bool(
        auth_status != anonymous_status
        or only_auth
        or only_anonymous
        or differing_headers
        or not auth_response
        or not anonymous_response
    )
    return AuthComparison(
        authenticated_status=auth_status,
        anonymous_status=anonymous_status,
        methods_only_authenticated=only_auth,
        methods_only_anonymous=only_anonymous,
        relevant_headers_differ=differing_headers,
        group="REVIEW RECOMMENDED" if changed else "INFORMATIONAL",
        observations=observations,
        confidence_note=(
            "The comparison uses only the user-supplied token and an anonymous request. "
            "It does not try alternate credentials, token mutations, or bypass techniques."
        ),
        recommendation=(
            "Validate authorization manually with known test identities and a documented "
            "access-control matrix before concluding that access is missing or bypassable."
        ),
    )
