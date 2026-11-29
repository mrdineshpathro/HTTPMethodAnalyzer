"""Baseline comparison and credential-safe JSON, CSV, and HTML reporting."""

from __future__ import annotations

import csv
import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from html import escape
from pathlib import Path
from typing import Any

from .analysis import get_header, parse_method_header
from .constants import CHECK_DESCRIPTIONS, DISCLAIMER, METHOD_HEADERS, VERSION
from .models import BaselineDiff, RedirectRecord, TargetScanResult
from .scanner import utc_now
from .security import redact_secrets, redact_url, scrub_data

logger = logging.getLogger(__name__)
BASELINE_SCHEMA_VERSION = 1


class BaselineError(ValueError):
    """Raised when a baseline file cannot be parsed or validated."""


def redirect_to_dict(
    redirect: RedirectRecord, secrets: Sequence[str]
) -> dict[str, Any]:
    return {
        "source_url": redact_url(redirect.source_url, secrets),
        "destination_url": redact_url(redirect.destination_url, secrets),
        "status_code": redirect.status_code,
        "followed": redirect.followed,
        "note": redact_secrets(redirect.note, secrets),
    }


def baseline_entry(result: TargetScanResult, secrets: Sequence[str]) -> dict[str, Any]:
    response = result.options_response
    by_header = {
        name: parse_method_header(get_header(response.headers, name))
        if response
        else []
        for name in METHOD_HEADERS
    }
    methods = sorted({method for values in by_header.values() for method in values})
    header_names = (
        sorted(
            {redact_secrets(name, secrets) for name in response.headers},
            key=str.lower,
        )
        if response
        else []
    )
    return {
        "target": redact_url(result.target, secrets),
        "scan_succeeded": result.succeeded,
        "status_code": response.status_code if response else None,
        "advertised_methods": methods,
        "advertised_by_header": by_header,
        "response_header_names": header_names,
    }


def build_baseline(
    results: Sequence[TargetScanResult], secrets: Sequence[str]
) -> dict[str, Any]:
    """Build the stable, minimal data needed for later comparisons."""
    return scrub_data(
        {
            "kind": "http-method-analyzer-baseline",
            "schema_version": BASELINE_SCHEMA_VERSION,
            "tool_version": VERSION,
            "created_at": utc_now(),
            "targets": [baseline_entry(result, secrets) for result in results],
        },
        secrets,
    )


def write_baseline(
    path: Path, results: Sequence[TargetScanResult], secrets: Sequence[str]
) -> None:
    payload = json.dumps(build_baseline(results, secrets), indent=2, sort_keys=True)
    path.write_text(payload + "\n", encoding="utf-8")
    logger.info("Baseline written")


def load_baseline(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BaselineError(f"could not read baseline: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise BaselineError("baseline root must be a JSON object")
    if data.get("kind") != "http-method-analyzer-baseline":
        raise BaselineError("file is not an HTTP Method Analyzer baseline")
    if data.get("schema_version") != BASELINE_SCHEMA_VERSION:
        raise BaselineError(
            f"unsupported baseline schema; expected {BASELINE_SCHEMA_VERSION}"
        )
    targets = data.get("targets")
    if not isinstance(targets, list):
        raise BaselineError("baseline targets must be a list")
    for entry in targets:
        if not isinstance(entry, dict) or not isinstance(entry.get("target"), str):
            raise BaselineError("baseline contains an invalid target entry")
    return data


def _string_set(entry: Mapping[str, Any], key: str) -> set[str]:
    value = entry.get(key, [])
    return (
        {item for item in value if isinstance(item, str)}
        if isinstance(value, list)
        else set()
    )


def _header_method_set(entry: Mapping[str, Any], header: str) -> set[str]:
    advertised = entry.get("advertised_by_header", {})
    if not isinstance(advertised, dict):
        return set()
    value = advertised.get(header, [])
    return (
        {item for item in value if isinstance(item, str)}
        if isinstance(value, list)
        else set()
    )


def compare_baseline(
    baseline: Mapping[str, Any],
    results: Sequence[TargetScanResult],
    secrets: Sequence[str],
) -> list[BaselineDiff]:
    """Compare current targets with a prior baseline, including removed targets."""
    old_entries = {
        redact_url(entry["target"], secrets): entry
        for entry in baseline.get("targets", [])
        if isinstance(entry, dict) and isinstance(entry.get("target"), str)
    }
    new_entries_list = [baseline_entry(result, secrets) for result in results]
    new_entries = {entry["target"]: entry for entry in new_entries_list}
    ordered_targets = list(new_entries)
    ordered_targets.extend(
        target for target in old_entries if target not in new_entries
    )

    differences: list[BaselineDiff] = []
    for target in ordered_targets:
        before = old_entries.get(target, {})
        after = new_entries.get(target, {})
        before_present = target in old_entries
        after_present = target in new_entries
        before_success = (
            before.get("scan_succeeded") is True if before_present else None
        )
        after_success = after.get("scan_succeeded") is True if after_present else None
        before_methods = _string_set(before, "advertised_methods")
        after_methods = _string_set(after, "advertised_methods")
        before_headers = _string_set(before, "response_header_names")
        after_headers = _string_set(after, "response_header_names")
        before_allow = _header_method_set(before, "Allow")
        after_allow = _header_method_set(after, "Allow")
        before_cors = _header_method_set(before, "Access-Control-Allow-Methods")
        after_cors = _header_method_set(after, "Access-Control-Allow-Methods")
        comparison_note = ""
        if after_present and not after_success:
            # A failed request provides no evidence that previously observed
            # methods or headers disappeared.
            after_methods = set(before_methods)
            after_headers = set(before_headers)
            after_allow = set(before_allow)
            after_cors = set(before_cors)
            comparison_note = (
                "Current OPTIONS scan failed; method and header disappearance was "
                "not inferred from missing evidence."
            )
        elif before_present and not before_success and after_success:
            comparison_note = (
                "The baseline had no successful OPTIONS response; current values are "
                "the first valid observations."
            )
        before_header_map = {name.lower(): name for name in before_headers}
        after_header_map = {name.lower(): name for name in after_headers}
        appeared_header_keys = after_header_map.keys() - before_header_map.keys()
        disappeared_header_keys = before_header_map.keys() - after_header_map.keys()
        differences.append(
            BaselineDiff(
                target=target,
                baseline_present=before_present,
                current_present=after_present,
                status_before=(
                    before.get("status_code")
                    if isinstance(before.get("status_code"), int)
                    else None
                ),
                status_after=(
                    after.get("status_code")
                    if isinstance(after.get("status_code"), int)
                    else None
                ),
                baseline_scan_succeeded=before_success,
                current_scan_succeeded=after_success,
                comparison_note=comparison_note,
                methods_appeared=sorted(after_methods - before_methods),
                methods_disappeared=sorted(before_methods - after_methods),
                headers_appeared=sorted(
                    (after_header_map[key] for key in appeared_header_keys),
                    key=str.lower,
                ),
                headers_disappeared=sorted(
                    (before_header_map[key] for key in disappeared_header_keys),
                    key=str.lower,
                ),
                allow_methods_appeared=sorted(after_allow - before_allow),
                allow_methods_disappeared=sorted(before_allow - after_allow),
                cors_methods_appeared=sorted(after_cors - before_cors),
                cors_methods_disappeared=sorted(before_cors - after_cors),
            )
        )
    return differences


def serialize_target(
    result: TargetScanResult, secrets: Sequence[str]
) -> dict[str, Any]:
    response = result.options_response
    options_data: dict[str, Any] | None = None
    if response:
        options_data = {
            "tested_url": redact_url(response.final_url, secrets),
            "status_code": response.status_code,
            "reason": redact_secrets(response.reason, secrets),
            "request_type": response.request_type,
            "attempt": response.attempt,
            "duration_ms": response.duration_ms,
            "auth_context": response.auth_context,
            "server": redact_secrets(
                get_header(response.headers, "Server") or "", secrets
            ),
            "advertised_headers": {
                name: redact_secrets(get_header(response.headers, name) or "", secrets)
                for name in METHOD_HEADERS
            },
            "response_header_names": sorted(
                (redact_secrets(name, secrets) for name in response.headers),
                key=str.lower,
            ),
            "redirects": [
                redirect_to_dict(redirect, secrets) for redirect in response.redirects
            ],
        }
    return {
        "target": redact_url(result.target, secrets),
        "started_at": result.started_at,
        "completed_at": result.completed_at,
        "succeeded": result.succeeded,
        "error": redact_secrets(result.error, secrets) if result.error else None,
        "options": options_data,
        "requests": [
            {
                "request_type": record.request_type,
                "method": record.method,
                "url": redact_url(record.url, secrets),
                "attempt": record.attempt,
                "auth_context": record.auth_context,
                "status_code": record.status_code,
                "duration_ms": record.duration_ms,
                "retries_used": record.retries_used,
                "retry_statuses": list(record.retry_statuses),
                "retry_delays": list(record.retry_delays),
                "declared_body_size": record.declared_body_size,
                "response_header_size": record.response_header_size,
                "relevant_headers": {
                    name: redact_secrets(value, secrets)
                    for name, value in record.relevant_headers.items()
                },
                "error": (
                    redact_secrets(record.error, secrets) if record.error else None
                ),
            }
            for record in result.request_records
        ],
        "methods": [asdict(finding) for finding in result.findings],
        "analysis_notes": [asdict(note) for note in result.analysis_notes],
        "consistency": [asdict(item) for item in result.consistency],
        "cors": asdict(result.cors) if result.cors else None,
        "authentication_comparison": (
            asdict(result.auth_comparison) if result.auth_comparison else None
        ),
        "openapi_comparisons": [
            {
                **asdict(item),
                "target": redact_url(item.target, secrets),
                "discrepancy": item.discrepancy,
            }
            for item in result.openapi_comparisons
        ],
        "custom_methods": [asdict(item) for item in result.custom_methods],
        "fingerprint": asdict(result.fingerprint) if result.fingerprint else None,
        "verification": [
            {
                "method": item.method,
                "outcome": item.outcome,
                "status_code": item.status_code,
                "final_url": (
                    redact_url(item.final_url, secrets) if item.final_url else None
                ),
                "interpretation": item.interpretation,
                "error": redact_secrets(item.error, secrets) if item.error else None,
                "redirects": [
                    redirect_to_dict(redirect, secrets) for redirect in item.redirects
                ],
            }
            for item in result.verification
        ],
    }


def build_report(
    results: Sequence[TargetScanResult],
    configuration: Mapping[str, Any],
    comparisons: Sequence[BaselineDiff],
    secrets: Sequence[str],
    ci_triggers: Sequence[str] = (),
) -> dict[str, Any]:
    """Build one report with separate sections for each supplied target."""
    target_data = [serialize_target(result, secrets) for result in results]
    group_counts = {
        "INFORMATIONAL": 0,
        "REVIEW RECOMMENDED": 0,
        "POTENTIALLY RISKY": 0,
    }
    for result in results:
        for finding in result.findings:
            group_counts[finding.group] = group_counts.get(finding.group, 0) + 1
        for note in result.analysis_notes:
            group_counts[note.group] = group_counts.get(note.group, 0) + 1
        for consistency in result.consistency:
            group_counts[consistency.group] = group_counts.get(consistency.group, 0) + 1
        for optional_analysis in (result.cors, result.auth_comparison):
            if optional_analysis:
                group_counts[optional_analysis.group] = (
                    group_counts.get(optional_analysis.group, 0) + 1
                )
        for comparison in result.openapi_comparisons:
            group_counts[comparison.group] = group_counts.get(comparison.group, 0) + 1
        for custom_method in result.custom_methods:
            group_counts[custom_method.group] = (
                group_counts.get(custom_method.group, 0) + 1
            )
        if result.fingerprint:
            group_counts[result.fingerprint.group] = (
                group_counts.get(result.fingerprint.group, 0) + 1
            )

    report = {
        "$schema": "./report-schema.json",
        "schema_version": "1.1.0",
        "tool": "HTTP Method Analyzer",
        "version": VERSION,
        "generated_at": utc_now(),
        "disclaimer": DISCLAIMER,
        "checks_performed": list(CHECK_DESCRIPTIONS),
        "methodology": {
            "network_scope": (
                "Only user-supplied URLs are requested. OPTIONS is the default; every "
                "additional request type requires explicit configuration."
            ),
            "response_sizes": (
                "Response bodies are not downloaded. Size comparison uses declared "
                "Content-Length and an approximate serialized response-header byte count."
            ),
            "fingerprinting": (
                "Status, selected headers, declared sizes, and timing are compared as "
                "observations. They cannot confirm a proxy, CDN, WAF, or origin identity."
            ),
            "privacy": (
                "Known secrets, authentication values, sensitive query values, and custom "
                "request-header values are redacted before reports or local history are written."
            ),
        },
        "configuration": dict(configuration),
        "summary": {
            "target_count": len(results),
            "successful_targets": sum(result.succeeded for result in results),
            "failed_targets": sum(not result.succeeded for result in results),
            "finding_groups": group_counts,
            "request_count": sum(len(result.request_records) for result in results),
            "retry_count": sum(
                record.retries_used
                for result in results
                for record in result.request_records
            ),
            "custom_method_count": sum(
                len(result.custom_methods) for result in results
            ),
            "fingerprint_observation_count": sum(
                len(result.fingerprint.observations)
                for result in results
                if result.fingerprint
            ),
            "baseline_changed_targets": sum(diff.changed for diff in comparisons),
            "ci_triggers": list(ci_triggers),
        },
        "baseline_comparison": [diff.to_dict() for diff in comparisons],
        "targets": target_data,
        "limitations": [
            "OPTIONS headers may be incomplete, inaccurate, path-specific, or generated by an intermediary.",
            "Allow advertises endpoint methods; Access-Control-Allow-Methods describes browser CORS permissions.",
            "An advertised method does not prove successful, unauthorized, or vulnerable behavior.",
            "Status codes alone cannot conclusively confirm method support.",
            "OpenAPI discrepancies can reflect documentation drift or incomplete advertisement, not a vulnerability.",
            "A permissive CORS response alone does not demonstrate exploitable authenticated data access.",
            "Authentication comparison uses only the supplied token and anonymous context; no bypass is attempted.",
            "Repeated agreement improves reproducibility but cannot guarantee future consistency.",
            "Response fingerprints are metadata observations and cannot confirm a proxy, CDN, or WAF.",
            "Declared Content-Length and approximate header bytes are compared without downloading response bodies.",
            "Custom methods are not sent without explicit opt-in; known state-changing methods remain blocked.",
            "Verification is bodyless, allow-listed, and explicitly opt-in.",
        ],
    }
    return scrub_data(report, secrets)


def write_json_report(path: Path, report: Mapping[str, Any]) -> None:
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    logger.info("JSON report written")


def write_csv_report(path: Path, report: Mapping[str, Any]) -> None:
    fieldnames = [
        "record_type",
        "target",
        "timestamp",
        "status_code",
        "method",
        "classification",
        "group",
        "sources",
        "outcome",
        "detail",
    ]
    rows: list[dict[str, Any]] = []
    for name, detail in report.get("methodology", {}).items():
        rows.append(
            {
                "record_type": "methodology",
                "outcome": name,
                "detail": detail,
            }
        )
    for limitation in report.get("limitations", []):
        rows.append(
            {
                "record_type": "limitation",
                "detail": limitation,
            }
        )
    for target in report.get("targets", []):
        options = target.get("options") or {}
        rows.append(
            {
                "record_type": "target",
                "target": target.get("target", ""),
                "timestamp": target.get("completed_at", ""),
                "status_code": options.get("status_code", ""),
                "outcome": "SUCCESS" if target.get("succeeded") else "ERROR",
                "detail": target.get("error") or "Initial OPTIONS analysis",
            }
        )
        for request in target.get("requests", []):
            rows.append(
                {
                    "record_type": "request",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "status_code": request.get("status_code") or "",
                    "method": request.get("method", ""),
                    "outcome": request.get("request_type", ""),
                    "detail": (
                        request.get("error")
                        or f"attempt={request.get('attempt')}; duration_ms={request.get('duration_ms')}; retries={request.get('retries_used')}; retry_statuses={request.get('retry_statuses')}; retry_delays_seconds={request.get('retry_delays')}; declared_body_size={request.get('declared_body_size')}; response_header_size={request.get('response_header_size')}; auth_context={request.get('auth_context')}"
                    ),
                }
            )
        for finding in target.get("methods", []):
            rows.append(
                {
                    "record_type": "advertised_method",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "method": finding.get("method", ""),
                    "classification": finding.get("classification", ""),
                    "group": finding.get("group", ""),
                    "sources": ";".join(finding.get("sources", [])),
                    "detail": finding.get("explanation", ""),
                }
            )
        for note in target.get("analysis_notes", []):
            rows.append(
                {
                    "record_type": "analysis_note",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "group": note.get("group", ""),
                    "detail": f"{note.get('title', '')}: {note.get('description', '')}",
                }
            )
        for consistency in target.get("consistency", []):
            rows.append(
                {
                    "record_type": "consistency",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "group": consistency.get("group", ""),
                    "outcome": (
                        "CONSISTENT"
                        if consistency.get("consistent") is True
                        else "INCONSISTENT"
                        if consistency.get("consistent") is False
                        else "NOT_MEASURED"
                    ),
                    "detail": (
                        f"{consistency.get('request_type', '')}: "
                        f"{consistency.get('confidence_note', '')}"
                    ),
                }
            )
        for comparison in target.get("openapi_comparisons", []):
            rows.append(
                {
                    "record_type": "openapi_comparison",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "group": comparison.get("group", ""),
                    "outcome": (
                        "DISCREPANCY" if comparison.get("discrepancy") else "MATCH"
                    ),
                    "detail": (
                        f"spec_path={comparison.get('specification_path', '')}; "
                        f"documented_not_advertised={','.join(comparison.get('documented_not_advertised', []))}; "
                        f"advertised_not_documented={','.join(comparison.get('advertised_not_documented', []))}"
                    ),
                }
            )
        cors = target.get("cors")
        if cors:
            rows.append(
                {
                    "record_type": "cors_analysis",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "status_code": cors.get("status_code") or "",
                    "method": cors.get("requested_method", ""),
                    "group": cors.get("group", ""),
                    "outcome": cors.get("origin_result", ""),
                    "detail": "; ".join(cors.get("observations", [])),
                }
            )
        auth = target.get("authentication_comparison")
        if auth:
            rows.append(
                {
                    "record_type": "authentication_comparison",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "group": auth.get("group", ""),
                    "outcome": (
                        f"authenticated={auth.get('authenticated_status')}; "
                        f"anonymous={auth.get('anonymous_status')}"
                    ),
                    "detail": "; ".join(auth.get("observations", [])),
                }
            )
        for custom_method in target.get("custom_methods", []):
            rows.append(
                {
                    "record_type": "custom_method",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "status_code": custom_method.get("status_code") or "",
                    "method": custom_method.get("method", ""),
                    "classification": custom_method.get("classification", ""),
                    "group": custom_method.get("group", ""),
                    "outcome": custom_method.get("active_outcome", ""),
                    "detail": custom_method.get("interpretation", ""),
                }
            )
        fingerprint = target.get("fingerprint")
        if fingerprint:
            rows.append(
                {
                    "record_type": "response_fingerprint",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "group": fingerprint.get("group", ""),
                    "outcome": "OBSERVATION",
                    "detail": (
                        f"statuses={fingerprint.get('statuses', [])}; "
                        f"declared_body_sizes={fingerprint.get('declared_body_sizes', [])}; "
                        f"header_sizes={fingerprint.get('response_header_sizes', [])}; "
                        f"varying={fingerprint.get('varying_fields', [])}"
                    ),
                }
            )
        for verification in target.get("verification", []):
            rows.append(
                {
                    "record_type": "verification",
                    "target": target.get("target", ""),
                    "timestamp": target.get("completed_at", ""),
                    "status_code": verification.get("status_code") or "",
                    "method": verification.get("method", ""),
                    "outcome": verification.get("outcome", ""),
                    "detail": verification.get("error")
                    or verification.get("interpretation", ""),
                }
            )
    for comparison in report.get("baseline_comparison", []):
        details = []
        for key in (
            "methods_appeared",
            "methods_disappeared",
            "headers_appeared",
            "headers_disappeared",
            "allow_methods_appeared",
            "allow_methods_disappeared",
            "cors_methods_appeared",
            "cors_methods_disappeared",
        ):
            if comparison.get(key):
                details.append(f"{key}={','.join(comparison[key])}")
        if comparison.get("status_before") != comparison.get("status_after"):
            details.append(
                f"status={comparison.get('status_before')}->{comparison.get('status_after')}"
            )
        if comparison.get("comparison_note"):
            details.append(str(comparison["comparison_note"]))
        rows.append(
            {
                "record_type": "baseline_change",
                "target": comparison.get("target", ""),
                "outcome": "CHANGED" if comparison.get("changed") else "UNCHANGED",
                "detail": "; ".join(details) or "No baseline changes",
            }
        )

    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    logger.info("CSV report written")


def _list_text(values: Sequence[Any]) -> str:
    return ", ".join(str(value) for value in values) if values else "None"


def write_html_report(path: Path, report: Mapping[str, Any]) -> None:
    """Write a self-contained report with no remote scripts, fonts, or styles."""
    summary = report.get("summary", {})
    finding_groups = summary.get("finding_groups", {})
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>HTTP Method Analyzer Report</title>",
        """<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#141d35;--text:#e2e8f0;--muted:#94a3b8;--cyan:#22d3ee;--purple:#a855f7;--green:#34d399;--amber:#fbbf24;--red:#fb7185}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}main{max-width:1180px;margin:auto;padding:28px}h1,h2,h3{line-height:1.2}h1{color:var(--cyan)}a{color:var(--cyan)}.notice{border-left:4px solid var(--amber);padding:12px;background:#201b25}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.card,.target{background:var(--panel);border:1px solid #2a3655;border-radius:12px;padding:16px;margin:14px 0}.value{font-size:1.5rem;font-weight:700}.muted{color:var(--muted)}table{width:100%;border-collapse:collapse;margin:10px 0}th,td{border:1px solid #33415f;padding:8px;text-align:left;vertical-align:top}th{background:#1d2945}.info{color:var(--cyan)}.review{color:var(--amber)}.risk{color:var(--red)}.ok{color:var(--green)}code{overflow-wrap:anywhere}ul{padding-left:22px}.badge{display:inline-block;padding:2px 8px;border-radius:99px;background:#263451}footer{margin-top:30px;color:var(--muted)}
</style></head><body><main>""",
        "<h1>HTTP Method Analyzer</h1>",
        f'<p class="muted">Generated {escape(str(report.get("generated_at", "")))}</p>',
        f'<p class="notice"><strong>{escape(str(report.get("disclaimer", DISCLAIMER)))}</strong></p>',
        "<h2>Summary dashboard</h2>",
        '<div class="cards">',
        f'<div class="card"><div class="muted">Targets</div><div class="value">{summary.get("target_count", 0)}</div></div>',
        f'<div class="card"><div class="muted">Successful</div><div class="value ok">{summary.get("successful_targets", 0)}</div></div>',
        f'<div class="card"><div class="muted">Failed</div><div class="value risk">{summary.get("failed_targets", 0)}</div></div>',
        f'<div class="card"><div class="muted">Baseline changes</div><div class="value review">{summary.get("baseline_changed_targets", 0)}</div></div>',
        f'<div class="card"><div class="muted">Informational</div><div class="value info">{finding_groups.get("INFORMATIONAL", 0)}</div></div>',
        f'<div class="card"><div class="muted">Review recommended</div><div class="value review">{finding_groups.get("REVIEW RECOMMENDED", 0)}</div></div>',
        f'<div class="card"><div class="muted">Potentially risky</div><div class="value risk">{finding_groups.get("POTENTIALLY RISKY", 0)}</div></div>',
        f'<div class="card"><div class="muted">Requests</div><div class="value">{summary.get("request_count", 0)}</div></div>',
        f'<div class="card"><div class="muted">Retries</div><div class="value">{summary.get("retry_count", 0)}</div></div>',
        f'<div class="card"><div class="muted">Fingerprint observations</div><div class="value review">{summary.get("fingerprint_observation_count", 0)}</div></div>',
        "</div>",
        "<h2>Methodology</h2><ul>",
    ]
    parts.extend(
        f"<li><strong>{escape(str(name).replace('_', ' ').title())}:</strong> {escape(str(detail))}</li>"
        for name, detail in report.get("methodology", {}).items()
    )
    parts.extend(
        [
            "</ul>",
            "<h2>Checks performed</h2><ul>",
        ]
    )
    parts.extend(
        f"<li>{escape(str(item))}</li>" for item in report.get("checks_performed", [])
    )
    parts.append("</ul>")

    comparisons = report.get("baseline_comparison", [])
    if comparisons:
        parts.extend(
            [
                "<h2>Baseline comparison</h2>",
                "<table><thead><tr><th>Target</th><th>State</th><th>Methods + / -</th><th>Headers + / -</th><th>Allow and CORS detail</th><th>Status</th></tr></thead><tbody>",
            ]
        )
        for item in comparisons:
            state = "CHANGED" if item.get("changed") else "UNCHANGED"
            parts.append(
                "<tr>"
                f"<td><code>{escape(str(item.get('target', '')))}</code></td>"
                f'<td>{escape(state)}<br><span class="muted">{escape(str(item.get("comparison_note", "")))}</span></td>'
                f"<td>+ {escape(_list_text(item.get('methods_appeared', [])))}<br>- {escape(_list_text(item.get('methods_disappeared', [])))}</td>"
                f"<td>+ {escape(_list_text(item.get('headers_appeared', [])))}<br>- {escape(_list_text(item.get('headers_disappeared', [])))}</td>"
                f"<td>Allow + {escape(_list_text(item.get('allow_methods_appeared', [])))} / - {escape(_list_text(item.get('allow_methods_disappeared', [])))}<br>CORS + {escape(_list_text(item.get('cors_methods_appeared', [])))} / - {escape(_list_text(item.get('cors_methods_disappeared', [])))}</td>"
                f"<td>{escape(str(item.get('status_before')))} → {escape(str(item.get('status_after')))}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")

    parts.append("<h2>Target results</h2>")
    for target in report.get("targets", []):
        options = target.get("options") or {}
        parts.extend(
            [
                '<section class="target">',
                f"<h3><code>{escape(str(target.get('target', '')))}</code></h3>",
                f"<p><strong>Completed:</strong> {escape(str(target.get('completed_at', '')))}<br>",
                f"<strong>Status:</strong> {escape(str(options.get('status_code', 'No response')))} {escape(str(options.get('reason', '')))}<br>",
                f"<strong>Tested URL:</strong> <code>{escape(str(options.get('tested_url', target.get('target', ''))))}</code></p>",
            ]
        )
        if target.get("error"):
            parts.append(
                f'<p class="risk"><strong>Error:</strong> {escape(str(target["error"]))}</p>'
            )
        if target.get("requests"):
            parts.append(
                "<h3>Request records</h3><table><thead><tr><th>Type</th><th>Attempt</th><th>Status</th><th>Timing</th><th>Sizes</th><th>Retries</th><th>Auth context</th></tr></thead><tbody>"
            )
            for request in target.get("requests", []):
                parts.append(
                    "<tr>"
                    f"<td>{escape(str(request.get('request_type', '')))}</td>"
                    f"<td>{escape(str(request.get('attempt', '')))}</td>"
                    f"<td>{escape(str(request.get('status_code') or request.get('error') or ''))}</td>"
                    f"<td>{escape(str(request.get('duration_ms') or ''))} ms</td>"
                    f"<td>declared body {escape(str(request.get('declared_body_size')))}; headers {escape(str(request.get('response_header_size')))} bytes</td>"
                    f"<td>{escape(str(request.get('retries_used', 0)))}; statuses {escape(str(request.get('retry_statuses', [])))}; delays {escape(str(request.get('retry_delays', [])))} s</td>"
                    f"<td>{escape(str(request.get('auth_context', '')))}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")
        headers = options.get("advertised_headers", {})
        parts.extend(
            [
                "<h3>Advertised headers</h3>",
                "<table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>",
            ]
        )
        for name in METHOD_HEADERS:
            parts.append(
                f"<tr><td>{escape(name)}</td><td><code>{escape(str(headers.get(name) or 'Not present'))}</code></td></tr>"
            )
        parts.append("</tbody></table>")
        parts.append(
            "<h3>Method findings</h3><table><thead><tr><th>Method</th><th>Group</th><th>Sources</th><th>Explanation</th></tr></thead><tbody>"
        )
        for finding in target.get("methods", []):
            css = (
                "risk"
                if finding.get("group") == "POTENTIALLY RISKY"
                else "review"
                if finding.get("group") == "REVIEW RECOMMENDED"
                else "info"
            )
            parts.append(
                "<tr>"
                f"<td><code>{escape(str(finding.get('method', '')))}</code></td>"
                f'<td class="{css}">{escape(str(finding.get("group", "")))}</td>'
                f"<td>{escape(_list_text(finding.get('sources', [])))}</td>"
                f"<td>{escape(str(finding.get('explanation', '')))}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")
        parts.append("<h3>Analysis notes</h3><ul>")
        for note in target.get("analysis_notes", []):
            parts.append(
                f"<li><strong>{escape(str(note.get('group', '')))} — {escape(str(note.get('title', '')))}</strong><br>{escape(str(note.get('description', '')))}</li>"
            )
        parts.append("</ul>")
        if target.get("consistency"):
            parts.append("<h3>Repeatability confidence</h3><ul>")
            for item in target.get("consistency", []):
                state = (
                    "consistent"
                    if item.get("consistent") is True
                    else "inconsistent"
                    if item.get("consistent") is False
                    else "not measured"
                )
                parts.append(
                    f"<li><strong>{escape(str(item.get('request_type', '')))}: {escape(state)}</strong><br>"
                    f"{escape(str(item.get('confidence_note', '')))}<br>Recommendation: "
                    f"{escape(str(item.get('recommendation', '')))}</li>"
                )
            parts.append("</ul>")
        if target.get("openapi_comparisons"):
            parts.append(
                "<h3>OpenAPI comparisons</h3><table><thead><tr><th>Specification / request path</th><th>Documented</th><th>Advertised</th><th>Discrepancy</th><th>Interpretation</th></tr></thead><tbody>"
            )
            for item in target.get("openapi_comparisons", []):
                discrepancy = "Yes" if item.get("discrepancy") else "No"
                parts.append(
                    "<tr>"
                    f"<td>{escape(str(item.get('specification_path', '')))} → {escape(str(item.get('request_path', '')))}</td>"
                    f"<td>{escape(_list_text(item.get('documented_methods', [])))}</td>"
                    f"<td>{escape(_list_text(item.get('advertised_methods', [])))}</td>"
                    f"<td>{escape(discrepancy)}</td>"
                    f"<td>{escape(str(item.get('observation', '')))}<br>{escape(str(item.get('confidence_note', '')))}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")
        cors = target.get("cors")
        if cors:
            parts.append(
                f"<h3>CORS preflight analysis</h3><p><strong>{escape(str(cors.get('group', '')))}</strong><br>"
                f"Origin result: {escape(str(cors.get('origin_result', '')))}; requested method: "
                f"{escape(str(cors.get('requested_method', '')))}; status: {escape(str(cors.get('status_code', '')))}</p><ul>"
            )
            parts.extend(
                f"<li>{escape(str(observation))}</li>"
                for observation in cors.get("observations", [])
            )
            parts.append(
                f"</ul><p>Confidence: {escape(str(cors.get('confidence_note', '')))}<br>"
                f"Recommendation: {escape(str(cors.get('recommendation', '')))}</p>"
            )
        auth = target.get("authentication_comparison")
        if auth:
            parts.append(
                f"<h3>Authentication comparison</h3><p><strong>{escape(str(auth.get('group', '')))}</strong><br>"
                f"Authenticated status: {escape(str(auth.get('authenticated_status', '')))}; "
                f"anonymous status: {escape(str(auth.get('anonymous_status', '')))}</p><ul>"
            )
            parts.extend(
                f"<li>{escape(str(observation))}</li>"
                for observation in auth.get("observations", [])
            )
            parts.append(
                f"</ul><p>Confidence: {escape(str(auth.get('confidence_note', '')))}<br>"
                f"Recommendation: {escape(str(auth.get('recommendation', '')))}</p>"
            )
        if target.get("custom_methods"):
            parts.append(
                "<h3>Custom method analysis</h3><table><thead><tr><th>Method</th><th>Classification</th><th>Recognized</th><th>Advertised</th><th>Active outcome</th><th>Interpretation</th></tr></thead><tbody>"
            )
            for item in target.get("custom_methods", []):
                parts.append(
                    "<tr>"
                    f"<td>{escape(str(item.get('method', '')))}</td>"
                    f"<td>{escape(str(item.get('classification', '')))}</td>"
                    f"<td>{escape(str(item.get('recognized', '')))}</td>"
                    f"<td>{escape(str(item.get('advertised', '')))}</td>"
                    f"<td>{escape(str(item.get('active_outcome', '')))}</td>"
                    f"<td>{escape(str(item.get('interpretation', '')))}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")
        fingerprint = target.get("fingerprint")
        if fingerprint:
            parts.append(
                f"<h3>Response fingerprint observations</h3><p><strong>{escape(str(fingerprint.get('group', '')))}</strong><br>"
                f"Statuses: {escape(_list_text(fingerprint.get('statuses', [])))}<br>"
                f"Declared body sizes: {escape(_list_text(fingerprint.get('declared_body_sizes', [])))}<br>"
                f"Response header sizes: {escape(_list_text(fingerprint.get('response_header_sizes', [])))}<br>"
                f"Timing: {escape(str(fingerprint.get('timing_min_ms')))}–{escape(str(fingerprint.get('timing_max_ms')))} ms</p><ul>"
            )
            for observation in fingerprint.get("observations", []):
                parts.append(
                    f"<li><strong>{escape(str(observation.get('category', '')))} — "
                    f"{escape(str(observation.get('indicator', '')))}</strong><br>"
                    f"{escape(str(observation.get('evidence', '')))}<br>Confidence: "
                    f"{escape(str(observation.get('confidence', '')))}</li>"
                )
            parts.append(
                f"</ul><p>Methodology note: {escape(str(fingerprint.get('confidence_note', '')))}<br>"
                f"Recommendation: {escape(str(fingerprint.get('recommendation', '')))}</p>"
            )
        if target.get("verification"):
            parts.append(
                "<h3>Opt-in verification</h3><table><thead><tr><th>Method</th><th>Outcome</th><th>Status</th><th>Interpretation</th></tr></thead><tbody>"
            )
            for item in target.get("verification", []):
                parts.append(
                    "<tr>"
                    f"<td>{escape(str(item.get('method', '')))}</td>"
                    f"<td>{escape(str(item.get('outcome', '')))}</td>"
                    f"<td>{escape(str(item.get('status_code') or ''))}</td>"
                    f"<td>{escape(str(item.get('error') or item.get('interpretation', '')))}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table>")
        parts.append("</section>")

    parts.append("<h2>Limitations</h2><ul>")
    parts.extend(
        f"<li>{escape(str(item))}</li>" for item in report.get("limitations", [])
    )
    parts.extend(
        [
            "</ul>",
            f"<footer>{escape(DISCLAIMER)} · HTTP Method Analyzer {escape(VERSION)}</footer>",
            "</main></body></html>",
        ]
    )
    path.write_text("\n".join(parts), encoding="utf-8")
    logger.info("HTML report written")
