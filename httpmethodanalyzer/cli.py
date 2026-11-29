"""Command-line interface and readable terminal presentation."""

from __future__ import annotations

import argparse
import logging
import math
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import requests

from .analysis import get_header
from .configuration import ConfigurationFileError, apply_yaml_configuration
from .constants import (
    BANNER,
    DISCLAIMER,
    FORBIDDEN_CUSTOM_HEADERS,
    HEADER_NAME,
    METHOD_HEADERS,
    METHOD_TOKEN,
    SAFE_VERIFY_NOTES,
    SENSITIVE_HEADERS,
    SENSITIVE_QUERY_KEYS,
    VERSION,
)
from .history import (
    HistoryError,
    delete_history,
    export_history,
    history_trends,
    read_history,
    store_results,
)
from .models import BaselineDiff, ScanConfig, TargetScanResult
from .openapi import (
    OpenAPIDocument,
    OpenAPIError,
    OpenAPIPathMapping,
    apply_openapi_comparisons,
    load_openapi,
    parse_path_mapping,
    validate_openapi_scope,
)
from .reporting import (
    BaselineError,
    build_report,
    compare_baseline,
    load_baseline,
    write_baseline,
    write_csv_report,
    write_html_report,
    write_json_report,
)
from .scanner import ScanInterrupted, Scanner, scan_targets
from .security import (
    expand_secrets,
    redact_secrets,
    redact_url,
    sanitize_terminal,
)
from .transport import RateLimiter


class ConfigurationError(ValueError):
    """Raised for configuration that argparse cannot validate directly."""


class Colors:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def apply(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def cyan(self, text: str) -> str:
        return self.apply("96", text)

    def green(self, text: str) -> str:
        return self.apply("92", text)

    def yellow(self, text: str) -> str:
        return self.apply("93", text)

    def red(self, text: str) -> str:
        return self.apply("91", text)

    def bold(self, text: str) -> str:
        return self.apply("1", text)


def positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if parsed <= 0 or not math.isfinite(parsed):
        raise argparse.ArgumentTypeError("must be a finite number greater than 0")
    return parsed


def nonnegative_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if parsed < 0 or not math.isfinite(parsed):
        raise argparse.ArgumentTypeError("must be a finite number of 0 or greater")
    return parsed


def positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return parsed


def concurrency_value(value: str) -> int:
    parsed = positive_int(value)
    if parsed > 10:
        raise argparse.ArgumentTypeError("must be between 1 and 10")
    return parsed


def repeat_value(value: str) -> int:
    parsed = positive_int(value)
    if parsed > 5:
        raise argparse.ArgumentTypeError("must be between 1 and 5")
    return parsed


def retry_count_value(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 0 <= parsed <= 5:
        raise argparse.ArgumentTypeError("must be between 0 and 5")
    return parsed


def findings_exit_code(value: str) -> int:
    parsed = positive_int(value)
    if not 6 <= parsed <= 125:
        raise argparse.ArgumentTypeError("must be between 6 and 125")
    return parsed


def http_method_value(value: str) -> str:
    method = value.strip().upper()
    if not METHOD_TOKEN.fullmatch(method):
        raise argparse.ArgumentTypeError("must be a valid HTTP method token")
    return method


def cors_origin_value(value: str) -> str:
    if "\r" in value or "\n" in value:
        raise argparse.ArgumentTypeError("Origin cannot contain newlines")
    origin = value.strip()
    if origin == "null":
        return origin
    try:
        parsed = urlsplit(origin)
        _ = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid Origin: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise argparse.ArgumentTypeError("Origin must be null or an http(s) origin")
    if parsed.username is not None or parsed.password is not None:
        raise argparse.ArgumentTypeError("Origin must not contain credentials")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise argparse.ArgumentTypeError(
            "Origin must contain only scheme, host, and optional port"
        )
    return origin.rstrip("/")


def validate_url(value: str) -> str:
    target = value.strip()
    try:
        parsed = urlsplit(target)
        _ = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid target URL: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise argparse.ArgumentTypeError(
            "target must be an absolute URL beginning with http:// or https://"
        )
    if not parsed.hostname:
        raise argparse.ArgumentTypeError("target URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise argparse.ArgumentTypeError(
            "credentials in target URLs are not allowed; use --token or --header"
        )
    return target


def validate_proxy(value: str) -> str:
    proxy = value.strip()
    try:
        parsed = urlsplit(proxy)
        _ = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid proxy URL: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise argparse.ArgumentTypeError(
            "proxy must be an absolute http:// or https:// URL"
        )
    return proxy


def build_parser() -> argparse.ArgumentParser:
    examples = """examples:
  %(prog)s https://example.com/
  %(prog)s --targets-file authorized.txt --concurrency 2 --rate-limit 1
  %(prog)s https://example.com/ --save-baseline baseline.json
  %(prog)s https://example.com/ --compare-baseline baseline.json --html report.html
  %(prog)s https://api.example/pets --openapi api.yaml --openapi-path /pets
  %(prog)s https://example.com/ --cors-origin https://client.example --cors-method GET
  %(prog)s https://example.com/ --token-file token.txt --compare-auth --repeat 3
  %(prog)s https://example.com/ --verify GET,HEAD --json report.json
  %(prog)s --config authorized-scan.yaml --timeout 5
  %(prog)s https://example.com/ --custom-methods GET,PROPFIND,BREW
  %(prog)s --history-db history.sqlite3 --history-show

Additional checks are explicit. Custom methods are analysis-only by default. Verification is restricted to GET, HEAD, OPTIONS, PROPFIND, and TRACE.
"""
    parser = argparse.ArgumentParser(
        prog="http_method_analyzer.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Passively analyze OPTIONS responses for one or more explicitly supplied "
            "authorized targets."
        ),
        epilog=examples + "\n" + DISCLAIMER,
    )
    parser.add_argument(
        "target", nargs="?", type=validate_url, help="one absolute HTTP or HTTPS URL"
    )
    parser.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help="reusable YAML configuration; explicit CLI options override it",
    )
    parser.add_argument(
        "--targets-file",
        action="append",
        type=Path,
        metavar="FILE",
        help="file containing authorized URLs, one per line; repeatable",
    )
    parser.add_argument(
        "--verify",
        action="append",
        metavar="METHODS",
        help=(
            "explicitly verify comma-separated methods; repeatable and restricted "
            "to GET, HEAD, OPTIONS, PROPFIND, and TRACE"
        ),
    )
    parser.add_argument(
        "--custom-methods",
        action="append",
        metavar="METHODS",
        help="comma-separated method names to classify without sending by default",
    )
    parser.add_argument(
        "--verify-custom-methods",
        action="store_true",
        help="explicitly send eligible custom methods as bodyless requests",
    )
    parser.add_argument(
        "--allow-unknown-method-verification",
        action="store_true",
        help="second opt-in for unknown custom methods; known state-changing methods stay blocked",
    )
    parser.add_argument(
        "--openapi",
        type=Path,
        metavar="FILE",
        help="local OpenAPI 3.x JSON or YAML file",
    )
    parser.add_argument(
        "--openapi-path",
        action="append",
        metavar="SPEC_PATH[=REQUEST_PATH]",
        help=(
            "explicit specification path to compare; optionally map it to the path "
            "of a supplied target URL; repeatable"
        ),
    )
    parser.add_argument(
        "--cors-origin",
        type=cors_origin_value,
        metavar="ORIGIN",
        help="explicitly opt in to a CORS preflight for this Origin",
    )
    parser.add_argument(
        "--cors-method",
        type=http_method_value,
        metavar="METHOD",
        help="requested method header for the explicit CORS preflight",
    )
    parser.add_argument(
        "--compare-auth",
        action="store_true",
        help="compare token-authenticated and anonymous OPTIONS responses",
    )
    parser.add_argument(
        "--repeat",
        type=repeat_value,
        default=1,
        metavar="COUNT",
        help="repeat passive, CORS, and auth checks 1 to 5 times (default: 1)",
    )
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help="custom request header (repeatable; values are never reported)",
    )
    auth_group = parser.add_mutually_exclusive_group()
    auth_group.add_argument(
        "--token", metavar="TOKEN", help="authentication token (prefer --token-file)"
    )
    auth_group.add_argument(
        "--token-file",
        type=Path,
        metavar="FILE",
        help="read an authentication token from a file",
    )
    parser.add_argument(
        "--auth-scheme",
        default="Bearer",
        metavar="SCHEME",
        help="Authorization scheme used with token options (default: Bearer)",
    )
    parser.add_argument(
        "--proxy",
        type=validate_proxy,
        metavar="URL",
        help="explicit HTTP(S) proxy for every request",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=positive_float,
        default=10.0,
        metavar="SECONDS",
        help="connect and read timeout per request (default: 10)",
    )
    tls_group = parser.add_mutually_exclusive_group()
    tls_group.add_argument(
        "-k",
        "--insecure",
        action="store_true",
        help="disable TLS certificate verification (unsafe)",
    )
    tls_group.add_argument(
        "--ca-bundle",
        type=Path,
        metavar="FILE",
        help="custom CA certificate bundle",
    )
    parser.add_argument(
        "--follow-redirects",
        action="store_true",
        help="follow redirects only while hostname remains unchanged",
    )
    parser.add_argument(
        "--allow-cross-host-redirects",
        action="store_true",
        help="explicitly permit cross-host redirects (credentials are stripped)",
    )
    parser.add_argument(
        "--max-redirects",
        type=positive_int,
        default=5,
        metavar="COUNT",
        help="maximum redirects per request (default: 5)",
    )
    parser.add_argument(
        "--concurrency",
        type=concurrency_value,
        default=2,
        metavar="COUNT",
        help="target workers from 1 to 10 (default: 2)",
    )
    parser.add_argument(
        "--rate-limit",
        type=nonnegative_float,
        default=0.5,
        metavar="SECONDS",
        help="global minimum interval between requests (default: 0.5)",
    )
    parser.add_argument(
        "--retries",
        type=retry_count_value,
        default=0,
        metavar="COUNT",
        help="retry safe requests up to 5 times for errors, 429, or transient 5xx (default: 0)",
    )
    parser.add_argument(
        "--retry-backoff",
        type=nonnegative_float,
        default=0.5,
        metavar="SECONDS",
        help="initial exponential retry backoff (default: 0.5)",
    )
    progress = parser.add_mutually_exclusive_group()
    progress.add_argument(
        "--progress", dest="progress", action="store_true", help="show progress"
    )
    progress.add_argument(
        "--no-progress",
        dest="progress",
        action="store_false",
        help="hide progress",
    )
    parser.set_defaults(progress=None)
    parser.add_argument(
        "--save-baseline",
        type=Path,
        metavar="FILE",
        help="save current results as a comparison baseline",
    )
    parser.add_argument(
        "--compare-baseline",
        type=Path,
        metavar="FILE",
        help="compare results with a previous baseline",
    )
    parser.add_argument(
        "--fail-on-change",
        action="store_true",
        help="exit with code 5 when baseline differences are found",
    )
    parser.add_argument(
        "--fail-on",
        action="append",
        choices=(
            "review",
            "risky",
            "openapi",
            "cors",
            "auth",
            "inconsistent",
            "fingerprint",
            "custom",
            "any",
        ),
        help="CI finding category that triggers the configurable findings exit code",
    )
    parser.add_argument(
        "--findings-exit-code",
        type=findings_exit_code,
        default=6,
        metavar="CODE",
        help="exit code for --fail-on findings, from 6 to 125 (default: 6)",
    )
    parser.add_argument(
        "--json",
        "--json-report",
        dest="json_report",
        type=Path,
        metavar="FILE",
        help="write a JSON report",
    )
    parser.add_argument(
        "--csv",
        "--csv-report",
        dest="csv_report",
        type=Path,
        metavar="FILE",
        help="write a CSV report",
    )
    parser.add_argument(
        "--html",
        "--html-report",
        dest="html_report",
        type=Path,
        metavar="FILE",
        help="write a self-contained HTML report",
    )
    parser.add_argument(
        "--history-db",
        type=Path,
        metavar="FILE",
        help="store completed scan results in a local SQLite database",
    )
    history_actions = parser.add_mutually_exclusive_group()
    history_actions.add_argument(
        "--history-show",
        action="store_true",
        help="show locally stored history and trends without scanning",
    )
    history_actions.add_argument(
        "--history-export",
        type=Path,
        metavar="FILE",
        help="export history as JSON or, with a .csv suffix, CSV",
    )
    history_actions.add_argument(
        "--history-delete",
        choices=("target", "all"),
        help="delete one target's history or all local history",
    )
    parser.add_argument(
        "--history-target",
        type=validate_url,
        metavar="URL",
        help="filter history actions to one stored target URL",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="WARNING",
        help="logging level (default: WARNING)",
    )
    parser.add_argument(
        "--log-file", type=Path, metavar="FILE", help="write logs to a file"
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def parse_custom_headers(values: Sequence[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in values:
        if "\r" in item or "\n" in item:
            raise ConfigurationError("custom headers cannot contain newlines")
        if ":" not in item:
            raise ConfigurationError("each custom header must use NAME:VALUE syntax")
        name, value = item.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name or not HEADER_NAME.fullmatch(name):
            raise ConfigurationError("a custom header has an invalid name")
        if name.lower() in FORBIDDEN_CUSTOM_HEADERS:
            raise ConfigurationError(
                f"custom {name} is blocked because verification requests send no body"
            )
        headers[name] = value
    return headers


def parse_verification_methods(values: Sequence[str] | None) -> list[str]:
    methods: list[str] = []
    seen: set[str] = set()
    for group in values or []:
        for item in group.split(","):
            method = item.strip().upper()
            if not method:
                continue
            if not METHOD_TOKEN.fullmatch(method):
                raise ConfigurationError("--verify contains an invalid HTTP method")
            if method not in seen:
                methods.append(method)
                seen.add(method)
    return methods


def parse_custom_method_names(values: Sequence[str] | None) -> list[str]:
    try:
        return parse_verification_methods(values)
    except ConfigurationError as exc:
        raise ConfigurationError(
            str(exc).replace("--verify", "--custom-methods")
        ) from exc


def load_token(args: argparse.Namespace) -> str | None:
    token = args.token
    if args.token_file:
        try:
            token = args.token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ConfigurationError(
                f"could not read token file: {sanitize_terminal(exc)}"
            ) from exc
    if token is not None:
        token = token.strip()
        if not token:
            raise ConfigurationError("authentication token cannot be empty")
        if "\r" in token or "\n" in token:
            raise ConfigurationError("authentication token cannot contain newlines")
        if not METHOD_TOKEN.fullmatch(args.auth_scheme):
            raise ConfigurationError("--auth-scheme must be a valid token")
    return token


def load_targets(
    single: str | None,
    files: Sequence[Path] | None,
    configured_targets: Sequence[str] = (),
) -> list[str]:
    targets: list[str] = []
    if single:
        targets.append(single)
    for index, configured_target in enumerate(configured_targets, start=1):
        try:
            targets.append(validate_url(configured_target))
        except argparse.ArgumentTypeError as exc:
            raise ConfigurationError(
                f"invalid configured target at position {index}: {exc}"
            ) from exc
    for path in files or []:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise ConfigurationError(
                f"could not read targets file {sanitize_terminal(path)}: "
                f"{sanitize_terminal(exc)}"
            ) from exc
        for line_number, line in enumerate(lines, start=1):
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            try:
                targets.append(validate_url(candidate))
            except argparse.ArgumentTypeError as exc:
                raise ConfigurationError(
                    f"invalid URL in {sanitize_terminal(path)} line {line_number}: {exc}"
                ) from exc
    unique: list[str] = []
    seen: set[str] = set()
    for target in targets:
        if target not in seen:
            unique.append(target)
            seen.add(target)
    if not unique:
        raise ConfigurationError(
            "supply a target URL, --targets-file, or both; target discovery is not used"
        )
    return unique


def configure_logging(level: str, log_file: Path | None) -> None:
    package_logger = logging.getLogger("httpmethodanalyzer")
    for existing_handler in package_logger.handlers:
        existing_handler.close()
    package_logger.handlers.clear()
    package_logger.propagate = False
    package_logger.setLevel(getattr(logging, level))
    handler: logging.Handler
    if log_file:
        try:
            handler = logging.FileHandler(log_file, encoding="utf-8")
        except OSError as exc:
            raise ConfigurationError(
                f"could not open log file: {sanitize_terminal(exc)}"
            ) from exc
    else:
        handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    package_logger.addHandler(handler)


def print_banner(colors: Colors) -> None:
    print(colors.cyan(BANNER.rstrip()))
    print(colors.bold(colors.yellow(f"[!] {DISCLAIMER}")))


def print_configuration(
    args: argparse.Namespace,
    targets: Sequence[str],
    custom_headers: Mapping[str, str],
    token: str | None,
    verification: Sequence[str],
    custom_methods: Sequence[str],
    colors: Colors,
    secrets: Sequence[str],
) -> None:
    print(f"\n{colors.bold('Configuration')}")
    print(f"  Authorized targets: {len(targets)}")
    print(f"  Concurrency:        {args.concurrency}")
    print(f"  Global rate limit:  {args.rate_limit:g} seconds between requests")
    print(f"  Timeout:            {args.timeout:g} seconds")
    tls = (
        "DISABLED"
        if args.insecure
        else "custom CA bundle"
        if args.ca_bundle
        else "enabled"
    )
    print(f"  TLS verification:   {tls}")
    print(f"  Proxy:              {'configured (hidden)' if args.proxy else 'none'}")
    names = ", ".join(custom_headers) if custom_headers else "none"
    print(f"  Custom headers:     {redact_secrets(names, secrets)} (values hidden)")
    print(f"  Authentication:     {'configured (hidden)' if token else 'none'}")
    print(
        f"  Verification:       {', '.join(verification) if verification else 'disabled'}"
    )
    print(f"  Repeated checks:    {args.repeat}")
    print(f"  Retries:            {args.retries} (backoff {args.retry_backoff:g}s)")
    print(
        f"  Custom methods:     {', '.join(custom_methods) or 'none'} "
        f"({'active opt-in' if args.verify_custom_methods else 'analysis only'})"
    )
    print(f"  History database:   {'configured' if args.history_db else 'disabled'}")
    cors = (
        f"{args.cors_origin} / {args.cors_method}" if args.cors_origin else "disabled"
    )
    print(f"  CORS preflight:     {cors}")
    print(f"  Auth comparison:    {'enabled' if args.compare_auth else 'disabled'}")
    print(
        f"  OpenAPI paths:      {len(args.openapi_path or []) if args.openapi else 0}"
    )
    redirects = (
        "cross-host explicitly allowed"
        if args.allow_cross_host_redirects
        else "same-host only"
        if args.follow_redirects
        else "disabled"
    )
    print(f"  Redirects:          {redirects}")
    if args.insecure:
        print(
            colors.red(
                "\n  [!] WARNING: TLS certificate verification is DISABLED for "
                "every target. Traffic authenticity cannot be verified."
            )
        )
    if "TRACE" in verification:
        print(
            colors.yellow(
                "  [!] TRACE may reflect request headers; response bodies are not read."
            )
        )


def print_target_result(
    index: int,
    total: int,
    result: TargetScanResult,
    colors: Colors,
    secrets: Sequence[str],
) -> None:
    print(
        f"\n{colors.bold(f'Target {index}/{total}:')} "
        f"{redact_url(result.target, secrets)}"
    )
    if result.error or not result.options_response:
        print(
            colors.red(
                f"  [-] {redact_secrets(result.error or 'No response', secrets)}"
            )
        )
        return
    response = result.options_response
    status = f"{response.status_code} {response.reason}".strip()
    print(f"  Completed: {result.completed_at}")
    print(f"  Tested URL: {redact_url(response.final_url, secrets)}")
    print(f"  OPTIONS status: {redact_secrets(status, secrets)}")
    for redirect in response.redirects:
        action = "FOLLOWED" if redirect.followed else "STOPPED"
        destination = (
            redact_url(redirect.destination_url, secrets)
            if redirect.destination_url
            else "missing Location"
        )
        print(f"  Redirect {action}: HTTP {redirect.status_code} -> {destination}")
        print(f"    {redact_secrets(redirect.note, secrets)}")

    print(f"\n  {colors.bold('Advertised method headers')}")
    for name in METHOD_HEADERS:
        value = get_header(response.headers, name)
        print(
            f"    {name}: {redact_secrets(value, secrets) if value else 'not present'}"
        )

    print(f"\n  {colors.bold('Findings grouped by review priority')}")
    groups = (
        ("POTENTIALLY RISKY", colors.red),
        ("REVIEW RECOMMENDED", colors.yellow),
        ("INFORMATIONAL", colors.cyan),
    )
    for group_name, color in groups:
        findings = [item for item in result.findings if item.group == group_name]
        notes = [item for item in result.analysis_notes if item.group == group_name]
        if not findings and not notes:
            continue
        print(f"    {color(group_name)}")
        for finding in findings:
            print(
                f"      - {finding.method} ({finding.classification}; "
                f"advertised by {', '.join(finding.sources)})"
            )
            print(
                f"        {finding.explanation}. Presence alone is not vulnerability evidence."
            )
        for note in notes:
            print(f"      - {note.title}")
            print(f"        {note.description}")

    if result.custom_methods:
        print(f"\n  {colors.bold('Custom method analysis')}")
        for item in result.custom_methods:
            recognized = "recognized" if item.recognized else "unknown semantics"
            print(
                f"    {item.method}: {item.classification}, {recognized}, "
                f"advertised={item.advertised}, active={item.active_outcome}"
            )
            print(f"      {item.explanation}.")
            print(f"      {item.interpretation}")

    if result.request_records:
        print(f"\n  {colors.bold('Request records')}")
        for record in result.request_records:
            status = (
                f"HTTP {record.status_code}"
                if record.status_code is not None
                else "ERROR"
            )
            timing = (
                f"{record.duration_ms:.3f} ms"
                if record.duration_ms is not None
                else "timing unavailable"
            )
            print(
                f"    {record.request_type} attempt {record.attempt}: "
                f"{status}, {timing}, auth={record.auth_context}, "
                f"retries={record.retries_used}, declared_body="
                f"{record.declared_body_size}, header_bytes={record.response_header_size}"
            )
            if record.retry_statuses or record.retry_delays:
                print(
                    f"      Retry statuses: {record.retry_statuses or 'request errors'}; "
                    f"delays: {record.retry_delays} seconds"
                )
            if record.error:
                print(f"      {redact_secrets(record.error, secrets)}")

    if result.fingerprint:
        fingerprint = result.fingerprint
        print(f"\n  {colors.bold('Response fingerprint observations')}")
        print(
            f"    Statuses: {fingerprint.statuses or 'none'}; declared body sizes: "
            f"{fingerprint.declared_body_sizes or 'unknown'}; response header sizes: "
            f"{fingerprint.response_header_sizes or 'unknown'}"
        )
        print(
            f"    Timing range: {fingerprint.timing_min_ms}–"
            f"{fingerprint.timing_max_ms} ms"
        )
        if fingerprint.varying_fields:
            print(f"    Varied: {', '.join(fingerprint.varying_fields)}")
        for observation in fingerprint.observations:
            print(
                f"    [{colors.yellow('OBSERVATION')}] {observation.category}: "
                f"{redact_secrets(observation.indicator, secrets)}"
            )
            print(f"      {redact_secrets(observation.evidence, secrets)}")
            print(
                f"      Confidence: {redact_secrets(observation.confidence, secrets)}"
            )
        print(f"    Confidence: {fingerprint.confidence_note}")
        print(f"    Recommendation: {fingerprint.recommendation}")

    if result.consistency:
        print(f"\n  {colors.bold('Repeatability confidence')}")
        for item in result.consistency:
            marker = (
                colors.yellow("REVIEW")
                if item.group == "REVIEW RECOMMENDED"
                else colors.cyan("INFO")
            )
            print(
                f"    [{marker}] {item.request_type}: "
                f"{item.successful_attempts}/{item.attempt_count} successful"
            )
            if item.inconsistent_fields:
                print(f"      Varied: {', '.join(item.inconsistent_fields)}")
            print(f"      {item.confidence_note}")
            print(f"      Recommendation: {item.recommendation}")

    for comparison in result.openapi_comparisons:
        print(f"\n  {colors.bold('OpenAPI comparison')}")
        marker = (
            colors.yellow("REVIEW") if comparison.discrepancy else colors.green("MATCH")
        )
        print(
            f"    [{marker}] specification {comparison.specification_path} -> "
            f"request {comparison.request_path}"
        )
        print(f"      Documented: {', '.join(comparison.documented_methods) or 'none'}")
        print(f"      Advertised: {', '.join(comparison.advertised_methods) or 'none'}")
        if comparison.documented_not_advertised:
            print(
                "      Documented but not advertised: "
                + ", ".join(comparison.documented_not_advertised)
            )
        if comparison.advertised_not_documented:
            print(
                "      Advertised but not documented: "
                + ", ".join(comparison.advertised_not_documented)
            )
        print(f"      {comparison.observation}")
        print(f"      Confidence: {comparison.confidence_note}")
        print(f"      Recommendation: {comparison.recommendation}")

    if result.cors:
        cors = result.cors
        print(f"\n  {colors.bold('CORS preflight analysis')}")
        marker = (
            colors.yellow("REVIEW")
            if cors.group == "REVIEW RECOMMENDED"
            else colors.cyan("INFO")
        )
        print(
            f"    [{marker}] Origin {redact_secrets(cors.origin, secrets)}; "
            f"requested method {cors.requested_method}; status {cors.status_code}"
        )
        print(
            f"      Access-Control-Allow-Origin: {cors.allow_origin or 'not present'}"
        )
        print(
            "      Access-Control-Allow-Methods: "
            + (", ".join(cors.allow_methods) or "not present")
        )
        print(
            f"      Access-Control-Allow-Credentials: "
            f"{cors.allow_credentials or 'not present'}"
        )
        print(f"      Vary: {', '.join(cors.vary) or 'not present'}")
        for observation in cors.observations:
            print(f"      - {observation}")
        print(f"      Confidence: {cors.confidence_note}")
        print(f"      Recommendation: {cors.recommendation}")

    if result.auth_comparison:
        auth = result.auth_comparison
        print(f"\n  {colors.bold('Authentication comparison')}")
        marker = (
            colors.yellow("REVIEW")
            if auth.group == "REVIEW RECOMMENDED"
            else colors.cyan("INFO")
        )
        print(
            f"    [{marker}] authenticated status {auth.authenticated_status}; "
            f"anonymous status {auth.anonymous_status}"
        )
        for observation in auth.observations:
            print(f"      - {observation}")
        print(f"      Confidence: {auth.confidence_note}")
        print(f"      Recommendation: {auth.recommendation}")

    if result.verification:
        print(f"\n  {colors.bold('Opt-in verification')}")
        for item in result.verification:
            if item.outcome == "BLOCKED":
                marker = colors.yellow("BLOCKED")
                summary = "not sent"
            elif item.outcome == "ERROR":
                marker = colors.red("ERROR")
                summary = redact_secrets(item.error or "request failed", secrets)
            else:
                marker = colors.cyan("RESPONSE")
                summary = f"HTTP {item.status_code}"
                if item.final_url:
                    summary += f" at {redact_url(item.final_url, secrets)}"
            print(f"    [{marker}] {item.method}: {summary}")
            print(f"      {redact_secrets(item.interpretation, secrets)}")
            if item.method in SAFE_VERIFY_NOTES:
                print(f"      Safety context: {SAFE_VERIFY_NOTES[item.method]}.")


def print_baseline_comparison(
    comparisons: Sequence[BaselineDiff], colors: Colors
) -> None:
    if not comparisons:
        return
    print(f"\n{colors.bold('Baseline comparison')}")
    for difference in comparisons:
        state = (
            colors.yellow("CHANGED")
            if difference.changed
            else colors.green("UNCHANGED")
        )
        print(f"  [{state}] {difference.target}")
        if not difference.baseline_present:
            print("    New target: no matching entry existed in the baseline.")
        if not difference.current_present:
            print("    Target disappeared: it was not included in the current scan.")
        if difference.comparison_note:
            print(f"    Note: {difference.comparison_note}")
        if difference.status_before != difference.status_after:
            print(
                f"    Status: {difference.status_before} -> {difference.status_after}"
            )
        for label, appeared, disappeared in (
            ("Methods", difference.methods_appeared, difference.methods_disappeared),
            (
                "Response headers",
                difference.headers_appeared,
                difference.headers_disappeared,
            ),
            (
                "Allow methods",
                difference.allow_methods_appeared,
                difference.allow_methods_disappeared,
            ),
            (
                "CORS methods",
                difference.cors_methods_appeared,
                difference.cors_methods_disappeared,
            ),
        ):
            if appeared:
                print(f"    {label} appeared: {', '.join(appeared)}")
            if disappeared:
                print(f"    {label} disappeared: {', '.join(disappeared)}")


def print_limitations(colors: Colors) -> None:
    print(f"\n{colors.bold('Methodology, interpretation, and limitations')}")
    print(
        "  * Methodology: only supplied URLs are requested; OPTIONS is the default and "
        "every additional request type requires explicit configuration."
    )
    print(
        "  * Methodology: response bodies are not downloaded; size comparison uses "
        "declared Content-Length and approximate response-header bytes."
    )
    print(
        "  * Allow is a server/resource advertisement; Access-Control-Allow-Methods "
        "is a browser CORS permission signal. They can differ legitimately."
    )
    print(
        "  * OPTIONS headers can be incomplete, path-specific, authentication-dependent, "
        "or generated by an intermediary."
    )
    print(
        "  * An advertised method or successful status does not prove intended behavior, "
        "unauthorized access, or a vulnerability."
    )
    print(
        "  * OpenAPI differences can reflect documentation drift or incomplete OPTIONS "
        "responses; they are observations, not confirmed security issues."
    )
    print(
        "  * A permissive CORS response is not proof of exploitable data access; browser "
        "credentials, permitted origins, and sensitive readable content all matter."
    )
    print(
        "  * Authentication comparison uses only the supplied token and an anonymous "
        "request; it does not attempt bypasses or alternate credentials."
    )
    print(
        "  * Proxy, CDN, and WAF indicators are response fingerprint observations only; "
        "headers, sizes, statuses, and timing can be spoofed or produced by origins."
    )
    print(
        "  * Custom methods are analysis-only unless explicitly enabled; known "
        "state-changing methods remain blocked from active checks."
    )
    print(
        "  * The tool scans only supplied URLs, discovers no targets, sends no request "
        "bodies, and never verifies state-changing methods."
    )


def _report_configuration(
    args: argparse.Namespace,
    custom_headers: Mapping[str, str],
    token: str | None,
    verification: Sequence[str],
    custom_methods: Sequence[str],
) -> dict[str, object]:
    return {
        "timeout_seconds": args.timeout,
        "global_rate_limit_seconds": args.rate_limit,
        "concurrency": args.concurrency,
        "tls_verification": (
            "disabled"
            if args.insecure
            else "custom_ca_bundle"
            if args.ca_bundle
            else "enabled"
        ),
        "proxy_configured": bool(args.proxy),
        "custom_header_names": list(custom_headers),
        "authentication_configured": token is not None
        or any(name.lower() == "authorization" for name in custom_headers),
        "verification_methods": list(verification),
        "custom_methods": list(custom_methods),
        "verify_custom_methods": args.verify_custom_methods,
        "allow_unknown_method_verification": args.allow_unknown_method_verification,
        "repeat_count": args.repeat,
        "max_retries": args.retries,
        "retry_backoff_seconds": args.retry_backoff,
        "history_storage_enabled": bool(args.history_db),
        "configuration_file_used": bool(args.config),
        "cors_preflight_configured": bool(args.cors_origin),
        "cors_origin": args.cors_origin or "",
        "cors_requested_method": args.cors_method or "",
        "authentication_comparison": args.compare_auth,
        "openapi_file_configured": bool(args.openapi),
        "openapi_paths": list(args.openapi_path or []),
        "ci_fail_conditions": list(args.fail_on or []),
        "findings_exit_code": args.findings_exit_code,
        "follow_redirects": bool(
            args.follow_redirects or args.allow_cross_host_redirects
        ),
        "allow_cross_host_redirects": args.allow_cross_host_redirects,
        "max_redirects": args.max_redirects,
    }


def triggered_ci_findings(
    results: Sequence[TargetScanResult], conditions: Sequence[str]
) -> list[str]:
    """Evaluate explicit CI policies without changing finding classifications."""
    requested = set(conditions)
    if "any" in requested:
        requested.update(
            {
                "review",
                "risky",
                "openapi",
                "cors",
                "auth",
                "inconsistent",
                "fingerprint",
                "custom",
            }
        )
    triggered: set[str] = set()
    for result in results:
        groups = [item.group for item in result.findings]
        groups.extend(item.group for item in result.analysis_notes)
        groups.extend(item.group for item in result.custom_methods)
        if result.fingerprint:
            groups.append(result.fingerprint.group)
        if "review" in requested and "REVIEW RECOMMENDED" in groups:
            triggered.add("review")
        if "risky" in requested and "POTENTIALLY RISKY" in groups:
            triggered.add("risky")
        if "openapi" in requested and any(
            comparison.discrepancy for comparison in result.openapi_comparisons
        ):
            triggered.add("openapi")
        if (
            "cors" in requested
            and result.cors
            and result.cors.group == "REVIEW RECOMMENDED"
        ):
            triggered.add("cors")
        if (
            "auth" in requested
            and result.auth_comparison
            and result.auth_comparison.group == "REVIEW RECOMMENDED"
        ):
            triggered.add("auth")
        if "inconsistent" in requested and any(
            item.consistent is False for item in result.consistency
        ):
            triggered.add("inconsistent")
        if (
            "fingerprint" in requested
            and result.fingerprint
            and result.fingerprint.observations
        ):
            triggered.add("fingerprint")
        if "custom" in requested and any(
            item.group != "INFORMATIONAL"
            or item.active_outcome in {"RESPONSE", "ERROR"}
            for item in result.custom_methods
        ):
            triggered.add("custom")
    return sorted(triggered)


def handle_history_action(args: argparse.Namespace, colors: Colors) -> int | None:
    action_requested = bool(
        args.history_show or args.history_export or args.history_delete
    )
    if not action_requested:
        return None
    if not args.history_db:
        print(
            colors.red("[-] History actions require --history-db FILE."),
            file=sys.stderr,
        )
        return 2
    if args.history_delete == "target" and not args.history_target:
        print(
            colors.red("[-] --history-delete target requires --history-target URL."),
            file=sys.stderr,
        )
        return 2
    if args.history_delete == "all" and args.history_target:
        print(
            colors.red(
                "[-] --history-target cannot be used with --history-delete all."
            ),
            file=sys.stderr,
        )
        return 2
    stored_target = redact_url(args.history_target, []) if args.history_target else None
    try:
        if args.history_show:
            records = read_history(args.history_db, stored_target)
            trends = history_trends(records)
            print(f"\n{colors.bold('Stored scan history')}: {len(records)} record(s)")
            for record in records:
                print(
                    f"  {record['scanned_at']} {record['target']} "
                    f"status={record['status_code']} methods="
                    f"{','.join(record['advertised_methods']) or 'none'}"
                )
            print(f"\n{colors.bold('Historical trends')}: {len(trends)} comparison(s)")
            for trend in trends:
                state = "CHANGED" if trend["changed"] else "UNCHANGED"
                print(
                    f"  [{state}] {trend['target']} {trend['from_timestamp']} -> "
                    f"{trend['to_timestamp']}"
                )
                for label, appeared, disappeared in (
                    (
                        "Methods",
                        trend["methods_appeared"],
                        trend["methods_disappeared"],
                    ),
                    (
                        "Headers",
                        trend["headers_appeared"],
                        trend["headers_disappeared"],
                    ),
                ):
                    if appeared:
                        print(f"    {label} appeared: {', '.join(appeared)}")
                    if disappeared:
                        print(f"    {label} disappeared: {', '.join(disappeared)}")
            return 0
        if args.history_export:
            if args.history_export.resolve() == args.history_db.resolve():
                raise HistoryError(
                    "history export cannot overwrite the SQLite database"
                )
            count = export_history(args.history_db, args.history_export, stored_target)
            print(
                colors.green(
                    f"[+] Exported {count} history record(s) to "
                    f"{sanitize_terminal(args.history_export)}"
                )
            )
            return 0
        deleted = delete_history(args.history_db, args.history_delete, stored_target)
        print(colors.green(f"[+] Deleted {deleted} history record(s)."))
        return 0
    except HistoryError as exc:
        print(
            colors.red(f"[-] History error: {sanitize_terminal(exc)}"), file=sys.stderr
        )
        return 3


def _write_outputs(
    args: argparse.Namespace,
    report: Mapping[str, object],
    results: Sequence[TargetScanResult],
    secrets: Sequence[str],
    colors: Colors,
) -> bool:
    outputs = (
        ("JSON report", args.json_report, lambda path: write_json_report(path, report)),
        ("CSV report", args.csv_report, lambda path: write_csv_report(path, report)),
        ("HTML report", args.html_report, lambda path: write_html_report(path, report)),
        (
            "baseline",
            args.save_baseline,
            lambda path: write_baseline(path, results, secrets),
        ),
    )
    success = True
    for label, path, writer in outputs:
        if path is None:
            continue
        try:
            writer(path)
        except OSError as exc:
            success = False
            print(
                colors.red(
                    f"[-] Could not write {label}: {redact_secrets(exc, secrets)}"
                ),
                file=sys.stderr,
            )
        else:
            print(
                colors.green(
                    f"[+] {label.capitalize()} written to "
                    f"{redact_secrets(path, secrets)}"
                )
            )
    return success


def main(argv: list[str] | None = None) -> int:
    supplied_args = argv if argv is not None else sys.argv[1:]
    colors = Colors(enabled="--no-color" not in supplied_args and sys.stdout.isatty())
    print_banner(colors)
    parser = build_parser()
    args = parser.parse_args(argv)
    configured_targets: list[str] = []
    if args.config:
        try:
            configured_targets = apply_yaml_configuration(
                args, parser, list(supplied_args), args.config
            )
        except ConfigurationFileError as exc:
            parser.error(f"configuration file error: {exc}")
    colors = Colors(enabled=not args.no_color and sys.stdout.isatty())
    history_exit = handle_history_action(args, colors)
    if history_exit is not None:
        return history_exit
    openapi_document: OpenAPIDocument | None = None
    openapi_mappings: list[OpenAPIPathMapping] = []

    try:
        targets = load_targets(args.target, args.targets_file, configured_targets)
        custom_headers = parse_custom_headers(args.header)
        verification = parse_verification_methods(args.verify)
        custom_methods = parse_custom_method_names(args.custom_methods)
        token = load_token(args)
        if token and any(name.lower() == "authorization" for name in custom_headers):
            raise ConfigurationError(
                "use either token options or a custom Authorization header, not both"
            )
        if args.compare_auth and not token:
            raise ConfigurationError("--compare-auth requires --token or --token-file")
        if args.verify_custom_methods and not custom_methods:
            raise ConfigurationError(
                "--verify-custom-methods requires --custom-methods"
            )
        if args.allow_unknown_method_verification and not args.verify_custom_methods:
            raise ConfigurationError(
                "--allow-unknown-method-verification requires --verify-custom-methods"
            )
        if bool(args.cors_origin) != bool(args.cors_method):
            raise ConfigurationError(
                "--cors-origin and --cors-method must be supplied together"
            )
        if bool(args.openapi) != bool(args.openapi_path):
            raise ConfigurationError(
                "--openapi and at least one --openapi-path must be supplied together"
            )
        if args.openapi:
            try:
                openapi_document = load_openapi(args.openapi)
                openapi_mappings = [
                    parse_path_mapping(value) for value in args.openapi_path or []
                ]
                validate_openapi_scope(openapi_document, openapi_mappings, targets)
            except OpenAPIError as exc:
                raise ConfigurationError(f"OpenAPI configuration error: {exc}") from exc
        if args.ca_bundle and not args.ca_bundle.is_file():
            raise ConfigurationError("--ca-bundle must refer to a readable file")
        if args.fail_on_change and not args.compare_baseline:
            raise ConfigurationError("--fail-on-change requires --compare-baseline")
        output_paths = [
            path
            for path in (
                args.json_report,
                args.csv_report,
                args.html_report,
                args.save_baseline,
                args.history_db,
                args.log_file,
            )
            if path is not None
        ]
        if len({path.resolve() for path in output_paths}) != len(output_paths):
            raise ConfigurationError(
                "JSON, CSV, HTML, baseline, and log outputs need different files"
            )
        protected_inputs = [
            path
            for path in (
                args.config,
                args.token_file,
                args.ca_bundle,
                args.openapi,
                *(args.targets_file or []),
            )
            if path is not None
        ]
        if {path.resolve() for path in output_paths} & {
            path.resolve() for path in protected_inputs
        }:
            raise ConfigurationError("an output file cannot overwrite an input file")
        if args.compare_baseline and any(
            path and path.resolve() == args.compare_baseline.resolve()
            for path in (
                args.json_report,
                args.csv_report,
                args.html_report,
                args.history_db,
                args.log_file,
            )
        ):
            raise ConfigurationError(
                "reports and logs cannot overwrite the comparison baseline"
            )
    except ConfigurationError as exc:
        parser.error(str(exc))

    headers = {
        "User-Agent": f"HTTP-Method-Analyzer/{VERSION}",
        "Accept": "*/*",
        **custom_headers,
    }
    if token:
        headers["Authorization"] = f"{args.auth_scheme} {token}"

    raw_secrets = [
        value
        for name, value in custom_headers.items()
        if value and (name.lower() in SENSITIVE_HEADERS or len(value) >= 4)
    ]
    if token:
        raw_secrets.extend((token, f"{args.auth_scheme} {token}"))
    if args.proxy:
        raw_secrets.append(args.proxy)
        proxy_parts = urlsplit(args.proxy)
        if proxy_parts.username:
            raw_secrets.append(proxy_parts.username)
        if proxy_parts.password:
            raw_secrets.append(proxy_parts.password)
    for target in targets:
        raw_secrets.extend(
            value
            for key, value in parse_qsl(urlsplit(target).query, keep_blank_values=True)
            if value and key.lower() in SENSITIVE_QUERY_KEYS
        )
    secrets = expand_secrets(raw_secrets)
    try:
        configure_logging(args.log_level, args.log_file)
    except ConfigurationError as exc:
        parser.error(redact_secrets(exc, secrets))

    previous_baseline: Mapping[str, object] | None = None
    if args.compare_baseline:
        try:
            previous_baseline = load_baseline(args.compare_baseline)
        except BaselineError as exc:
            print(
                colors.red(f"[-] Baseline error: {redact_secrets(exc, secrets)}"),
                file=sys.stderr,
            )
            return 4

    print_configuration(
        args,
        targets,
        custom_headers,
        token,
        verification,
        custom_methods,
        colors,
        secrets,
    )
    if args.insecure:
        requests.packages.urllib3.disable_warnings(  # type: ignore[attr-defined]
            requests.packages.urllib3.exceptions.InsecureRequestWarning  # type: ignore[attr-defined]
        )
    verify_tls: bool | str = (
        False if args.insecure else str(args.ca_bundle) if args.ca_bundle else True
    )
    proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None
    config = ScanConfig(
        headers=headers,
        timeout=args.timeout,
        verify_tls=verify_tls,
        proxies=proxies,
        follow_redirects=(args.follow_redirects or args.allow_cross_host_redirects),
        allow_cross_host_redirects=args.allow_cross_host_redirects,
        max_redirects=args.max_redirects,
        verification_methods=verification,
        repeat_count=args.repeat,
        cors_origin=args.cors_origin,
        cors_method=args.cors_method,
        compare_auth=args.compare_auth,
        custom_methods=custom_methods,
        verify_custom_methods=args.verify_custom_methods,
        allow_unknown_method_verification=args.allow_unknown_method_verification,
        max_retries=args.retries,
        retry_backoff=args.retry_backoff,
    )
    scanner = Scanner(config, RateLimiter(args.rate_limit), secrets)
    show_progress = args.progress if args.progress is not None else len(targets) > 1

    def progress(completed: int, total: int, target: str, succeeded: bool) -> None:
        state = colors.green("OK") if succeeded else colors.red("ERROR")
        print(
            f"[progress {completed}/{total}] {state} {redact_url(target, secrets)}",
            flush=True,
        )

    print(
        f"\n{colors.cyan('[*]')} Starting passive OPTIONS analysis for "
        f"{len(targets)} supplied target(s)..."
    )
    interrupted = False
    try:
        results = scan_targets(
            targets,
            scanner,
            min(args.concurrency, len(targets)),
            progress if show_progress else None,
        )
    except ScanInterrupted as exc:
        interrupted = True
        results = exc.completed_results
        print(
            colors.yellow(
                f"\n[!] Scan interrupted; preserving {len(results)} completed target result(s)."
            ),
            file=sys.stderr,
        )
    if openapi_document:
        apply_openapi_comparisons(openapi_document, openapi_mappings, results)
    for index, result in enumerate(results, start=1):
        print_target_result(index, len(results), result, colors, secrets)

    history_ok = True
    if args.history_db and results:
        try:
            stored = store_results(args.history_db, results, secrets)
        except HistoryError as exc:
            history_ok = False
            print(
                colors.red(
                    f"[-] Could not store history: {redact_secrets(exc, secrets)}"
                ),
                file=sys.stderr,
            )
        else:
            print(colors.green(f"[+] Stored {stored} result(s) in local history."))

    comparisons = (
        compare_baseline(previous_baseline, results, secrets)
        if previous_baseline
        else []
    )
    print_baseline_comparison(comparisons, colors)
    print_limitations(colors)
    ci_triggers = triggered_ci_findings(results, args.fail_on or [])
    if ci_triggers:
        print(
            colors.yellow(
                "\n[!] CI finding policy triggered: " + ", ".join(ci_triggers)
            )
        )

    report = build_report(
        results,
        _report_configuration(
            args, custom_headers, token, verification, custom_methods
        ),
        comparisons,
        secrets,
        ci_triggers,
    )
    outputs_ok = _write_outputs(args, report, results, secrets, colors)
    failed_targets = sum(not result.succeeded for result in results)
    changed = any(item.changed for item in comparisons)
    print(
        f"\n{colors.bold('Summary')}: {len(results) - failed_targets}/"
        f"{len(results)} target(s) analyzed successfully; "
        f"{sum(item.changed for item in comparisons)} baseline change(s)."
    )
    if interrupted:
        return 130
    if not outputs_ok or not history_ok:
        return 3
    if failed_targets:
        return 2
    if args.fail_on_change and changed:
        return 5
    if ci_triggers:
        return args.findings_exit_code
    return 0
