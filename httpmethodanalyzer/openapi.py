"""Local OpenAPI 3.x loading and explicitly scoped path comparison."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from .analysis import collect_advertised_methods
from .models import OpenAPIComparison, TargetScanResult

OPENAPI_METHOD_KEYS = {
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
}


class OpenAPIError(ValueError):
    """Raised for an invalid, unsupported, or unscoped OpenAPI input."""


@dataclass(frozen=True)
class OpenAPIPathMapping:
    specification_path: str
    request_path: str


@dataclass
class OpenAPIDocument:
    source: Path
    version: str
    paths: dict[str, Any]

    def methods_for(self, path: str) -> list[str]:
        item = self.paths.get(path)
        if not isinstance(item, dict):
            return []
        return sorted(
            key.upper()
            for key, value in item.items()
            if key.lower() in OPENAPI_METHOD_KEYS and isinstance(value, dict)
        )


def load_openapi(path: Path) -> OpenAPIDocument:
    """Load local JSON or YAML safely; external references are not followed."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OpenAPIError(f"could not read OpenAPI file: {exc}") from exc
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            data = yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise OpenAPIError(f"OpenAPI file could not be parsed: {exc}") from exc
    if not isinstance(data, dict):
        raise OpenAPIError("OpenAPI document root must be an object")
    version = data.get("openapi")
    if not isinstance(version, str) or not version.startswith("3."):
        raise OpenAPIError("only OpenAPI 3.x documents are supported")
    paths = data.get("paths")
    if not isinstance(paths, dict):
        raise OpenAPIError("OpenAPI document must contain a paths object")
    return OpenAPIDocument(source=path, version=version, paths=paths)


def parse_path_mapping(value: str) -> OpenAPIPathMapping:
    """Parse SPEC_PATH or SPEC_PATH=CONCRETE_REQUEST_PATH."""
    if "\r" in value or "\n" in value:
        raise OpenAPIError("OpenAPI path mappings cannot contain newlines")
    specification_path, separator, request_path = value.partition("=")
    specification_path = specification_path.strip()
    request_path = request_path.strip() if separator else specification_path
    for label, path in (
        ("specification", specification_path),
        ("request", request_path),
    ):
        if not path.startswith("/"):
            raise OpenAPIError(f"{label} path must begin with /")
        parsed = urlsplit(path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            raise OpenAPIError(
                f"{label} path must not contain a host, query, or fragment"
            )
    return OpenAPIPathMapping(specification_path, request_path)


def validate_openapi_scope(
    document: OpenAPIDocument,
    mappings: list[OpenAPIPathMapping],
    targets: list[str],
) -> None:
    """Ensure every compared path was explicitly selected and supplied as a target URL."""
    if not mappings:
        raise OpenAPIError(
            "--openapi requires at least one --openapi-path; paths are never auto-scanned"
        )
    target_paths = {urlsplit(target).path or "/" for target in targets}
    for mapping in mappings:
        if mapping.specification_path not in document.paths:
            raise OpenAPIError(
                f"selected specification path does not exist: {mapping.specification_path}"
            )
        if mapping.request_path not in target_paths:
            raise OpenAPIError(
                "each --openapi-path request path must match the path of an explicitly "
                f"supplied target URL: {mapping.request_path}"
            )


def apply_openapi_comparisons(
    document: OpenAPIDocument,
    mappings: list[OpenAPIPathMapping],
    results: list[TargetScanResult],
) -> None:
    """Attach comparisons only to matching user-supplied target paths."""
    by_request_path: dict[str, list[OpenAPIPathMapping]] = {}
    for mapping in mappings:
        by_request_path.setdefault(mapping.request_path, []).append(mapping)
    for result in results:
        if not result.options_response:
            continue
        request_path = urlsplit(result.target).path or "/"
        for mapping in by_request_path.get(request_path, []):
            documented = document.methods_for(mapping.specification_path)
            advertised = sorted(
                collect_advertised_methods(result.options_response.headers)[0]
            )
            documented_only = sorted(set(documented) - set(advertised))
            advertised_only = sorted(set(advertised) - set(documented))
            discrepancy = bool(documented_only or advertised_only)
            if discrepancy:
                observation = (
                    "The local OpenAPI documentation and this OPTIONS advertisement "
                    "differ. Documentation drift, generated OPTIONS handlers, gateways, "
                    "authentication, or incomplete advertisements can cause this."
                )
                recommendation = (
                    "Review the selected operation definitions and server routing manually. "
                    "Do not treat either side as proof that a method is usable or exposed."
                )
            else:
                observation = (
                    "The documented and advertised method sets matched for this selected "
                    "path at scan time."
                )
                recommendation = (
                    "Continue validating authorization and behavior separately; agreement "
                    "does not prove implementation correctness or security."
                )
            result.openapi_comparisons.append(
                OpenAPIComparison(
                    target=result.target,
                    specification_path=mapping.specification_path,
                    request_path=mapping.request_path,
                    documented_methods=documented,
                    advertised_methods=advertised,
                    documented_not_advertised=documented_only,
                    advertised_not_documented=advertised_only,
                    group=("REVIEW RECOMMENDED" if discrepancy else "INFORMATIONAL"),
                    observation=observation,
                    confidence_note=(
                        "This comparison covers only the explicitly selected local path and "
                        "one server advertisement. External $ref files are not resolved, and "
                        "OPTIONS can be incomplete or generated by an intermediary."
                    ),
                    recommendation=recommendation,
                )
            )
