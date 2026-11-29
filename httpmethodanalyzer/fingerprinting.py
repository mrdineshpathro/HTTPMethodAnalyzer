"""Conservative response fingerprint comparison and intermediary observations."""

from __future__ import annotations

from collections.abc import Sequence

from .constants import FINGERPRINT_HEADERS
from .models import FingerprintAnalysis, FingerprintObservation, RequestRecord

HEADER_INDICATORS = {
    "via": "Via is commonly added by proxies or gateways.",
    "x-cache": "X-Cache commonly describes cache or CDN handling.",
    "x-cache-hits": "X-Cache-Hits commonly describes intermediary cache activity.",
    "x-cdn": "X-CDN explicitly suggests a content-delivery intermediary.",
    "x-varnish": "X-Varnish is commonly associated with a Varnish cache or proxy.",
    "x-served-by": "X-Served-By can identify an intermediary serving node.",
    "cf-ray": "CF-Ray is commonly associated with Cloudflare handling.",
    "cf-cache-status": "CF-Cache-Status is commonly associated with Cloudflare caching.",
    "x-amz-cf-id": "X-Amz-Cf-Id is commonly associated with Amazon CloudFront.",
    "x-akamai-transformed": "X-Akamai-Transformed is commonly associated with Akamai.",
    "x-sucuri-id": "X-Sucuri-ID is commonly associated with Sucuri edge or WAF handling.",
    "x-iinfo": "X-Iinfo is commonly associated with Imperva/Incapsula handling.",
}
SERVER_VALUE_INDICATORS = {
    "cloudflare": "The Server value contains Cloudflare.",
    "cloudfront": "The Server value contains CloudFront.",
    "akamai": "The Server value contains Akamai.",
    "varnish": "The Server value contains Varnish.",
    "sucuri": "The Server value contains Sucuri.",
    "imperva": "The Server value contains Imperva.",
    "incapsula": "The Server value contains Incapsula.",
    "envoy": "The Server value contains Envoy, which can operate as a gateway or proxy.",
    "squid": "The Server value contains Squid, commonly used as a proxy/cache.",
}


def analyze_fingerprint(records: Sequence[RequestRecord]) -> FingerprintAnalysis:
    """Compare response metadata without claiming to identify infrastructure conclusively."""
    successful = [record for record in records if record.status_code is not None]
    statuses = sorted(
        {record.status_code for record in successful if record.status_code}
    )
    body_sizes = sorted(
        {
            record.declared_body_size
            for record in successful
            if record.declared_body_size is not None
        }
    )
    header_sizes = sorted(
        {
            record.response_header_size
            for record in successful
            if record.response_header_size is not None
        }
    )
    timings = [
        record.duration_ms for record in successful if record.duration_ms is not None
    ]
    selected_headers: dict[str, list[str]] = {}
    for header in FINGERPRINT_HEADERS:
        values = sorted(
            {
                record.relevant_headers[header]
                for record in successful
                if record.relevant_headers.get(header)
            }
        )
        if values:
            selected_headers[header] = values

    varying_fields: list[str] = []
    if len(statuses) > 1:
        varying_fields.append("status codes")
    if len(body_sizes) > 1:
        varying_fields.append("declared response body sizes")
    if len(header_sizes) > 1:
        varying_fields.append("response header sizes")
    for header, values in selected_headers.items():
        if len(values) > 1:
            varying_fields.append(header)

    observations: list[FingerprintObservation] = []
    observed_header_names = {
        name.lower(): name for record in successful for name in record.relevant_headers
    }
    for lower_name, explanation in HEADER_INDICATORS.items():
        if lower_name in observed_header_names:
            name = observed_header_names[lower_name]
            observations.append(
                FingerprintObservation(
                    category="POSSIBLE INTERMEDIARY",
                    indicator=name,
                    evidence=explanation,
                    confidence=(
                        "Header names can be inserted, removed, or spoofed, so this is "
                        "not confirmed infrastructure identification."
                    ),
                )
            )

    for server_value in selected_headers.get("Server", []):
        lower_value = server_value.lower()
        for marker, explanation in SERVER_VALUE_INDICATORS.items():
            if marker in lower_value:
                observations.append(
                    FingerprintObservation(
                        category="POSSIBLE INTERMEDIARY",
                        indicator=f"Server: {server_value}",
                        evidence=explanation,
                        confidence=(
                            "Server banners are self-reported and can describe an origin, "
                            "proxy, CDN, WAF, or a deliberately altered value."
                        ),
                    )
                )

    filtering_statuses = sorted(set(statuses) & {403, 406, 429, 503})
    if filtering_statuses:
        observations.append(
            FingerprintObservation(
                category="POSSIBLE FILTERING OR RATE CONTROL",
                indicator="HTTP "
                + ", ".join(str(value) for value in filtering_statuses),
                evidence=(
                    "These statuses are sometimes produced by WAFs, gateways, CDNs, or "
                    "rate limiters, but applications and origin servers also use them."
                ),
                confidence="Status alone cannot identify the responding component.",
            )
        )

    timing_min = min(timings) if timings else None
    timing_max = max(timings) if timings else None
    if (
        timing_min is not None
        and timing_max is not None
        and timing_max - timing_min >= 100
        and timing_max >= max(timing_min * 3, 100)
    ):
        observations.append(
            FingerprintObservation(
                category="TIMING VARIATION",
                indicator=f"{timing_min:.3f}–{timing_max:.3f} ms",
                evidence=(
                    "Large timing variation was observed across checks. Caching, routing, "
                    "load, rate controls, or normal network conditions may explain it."
                ),
                confidence="Timing variation cannot identify a proxy, CDN, or WAF by itself.",
            )
        )

    review = bool(observations or varying_fields)
    return FingerprintAnalysis(
        statuses=statuses,
        declared_body_sizes=body_sizes,
        response_header_sizes=header_sizes,
        timing_min_ms=round(timing_min, 3) if timing_min is not None else None,
        timing_max_ms=round(timing_max, 3) if timing_max is not None else None,
        selected_headers=selected_headers,
        varying_fields=varying_fields,
        observations=observations,
        group="REVIEW RECOMMENDED" if review else "INFORMATIONAL",
        confidence_note=(
            "Fingerprinting uses response metadata only. Headers, declared sizes, status, "
            "and timing are observations that can be affected or spoofed by any layer."
        ),
        recommendation=(
            "Correlate with authorized infrastructure logs, DNS/CDN configuration, and "
            "controlled direct-origin tests before attributing a response to a proxy, CDN, or WAF."
        ),
    )
