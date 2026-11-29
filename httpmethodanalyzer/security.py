"""Validation and redaction helpers that keep credentials out of reports."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

from .constants import SENSITIVE_QUERY_KEYS


def sanitize_terminal(value: object) -> str:
    """Replace terminal control characters in untrusted values."""
    return "".join(char if char.isprintable() else "?" for char in str(value))


def expand_secrets(values: Sequence[str]) -> list[str]:
    """Include common URL-encoded forms of values that must be redacted."""
    expanded: set[str] = set()
    for value in values:
        if not value:
            continue
        expanded.add(value)
        expanded.add(quote(value, safe=""))
        expanded.add(quote_plus(value, safe=""))
    return sorted(expanded, key=len, reverse=True)


def redact_secrets(value: object, secrets: Sequence[str]) -> str:
    """Redact known secrets without corrupting every occurrence of short letters."""
    text = sanitize_terminal(value)
    for secret in sorted((item for item in secrets if item), key=len, reverse=True):
        if len(secret) >= 4:
            text = text.replace(secret, "[REDACTED]")
        else:
            text = re.sub(
                rf"(?<![A-Za-z0-9]){re.escape(secret)}(?![A-Za-z0-9])",
                "[REDACTED]",
                text,
            )
    return text


def redact_url(url: str, secrets: Sequence[str]) -> str:
    """Remove URL credentials, fragments, known secret query values, and tokens."""
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        netloc = f"{hostname}{port}"
        query = urlencode(
            [
                (key, "[REDACTED]" if key.lower() in SENSITIVE_QUERY_KEYS else value)
                for key, value in parse_qsl(parsed.query, keep_blank_values=True)
            ],
            doseq=True,
        ).replace("%5BREDACTED%5D", "[REDACTED]")
        cleaned = urlunsplit((parsed.scheme, netloc, parsed.path, query, ""))
    except ValueError:
        cleaned = url
    return redact_secrets(cleaned, secrets)


def scrub_data(value: Any, secrets: Sequence[str]) -> Any:
    """Recursively redact strings immediately before serialization."""
    if isinstance(value, str):
        return redact_secrets(value, secrets)
    if isinstance(value, dict):
        return {str(key): scrub_data(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_data(item, secrets) for item in value]
    return value
