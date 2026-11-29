"""Project-wide constants for HTTP Method Analyzer."""

from __future__ import annotations

import re

VERSION = "5.0.0"
DISCLAIMER = "Use only on systems you own or are authorized to test."

BANNER = r"""
 _   _ _____ _____ ____    __  __ _____ _____ _   _  ___  ____
| | | |_   _|_   _|  _ \  |  \/  | ____|_   _| | | |/ _ \|  _ \
| |_| | | |   | | | |_) | | |\/| |  _|   | | | |_| | | | | | | |
|  _  | | |   | | |  __/  | |  | | |___  | | |  _  | |_| | |_| |
|_| |_| |_|   |_| |_|     |_|  |_|_____| |_| |_| |_|\___/|____/

HTTP METHOD ANALYZER
GitHub: https://github.com/mrdineshpathro
Instagram: https://www.instagram.com/mr_dineshpatro
Support: https://buymeacoffee.com/mrdineshpathro
"""

METHOD_HEADERS = ("Allow", "Access-Control-Allow-Methods")
CORS_HEADERS = (
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Methods",
    "Access-Control-Allow-Credentials",
    "Vary",
)
FINGERPRINT_HEADERS = (
    "Server",
    "Via",
    "Age",
    "X-Cache",
    "X-Cache-Hits",
    "X-CDN",
    "X-Varnish",
    "X-Served-By",
    "CF-Ray",
    "CF-Cache-Status",
    "X-Amz-Cf-Id",
    "X-Akamai-Transformed",
    "X-Sucuri-ID",
    "X-Iinfo",
)
RELEVANT_RESPONSE_HEADERS = (
    "Allow",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Methods",
    "Access-Control-Allow-Credentials",
    "Access-Control-Allow-Headers",
    "Vary",
    "DAV",
    "Content-Length",
    *FINGERPRINT_HEADERS,
)
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
METHOD_TOKEN = re.compile(r"^[A-Za-z][A-Za-z0-9!#$%&'*+.^_`|~-]*$")
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

COMMON_METHODS = {"GET", "HEAD", "POST", "OPTIONS"}
RISKY_METHODS = {
    "PUT": "may create or replace server resources",
    "DELETE": "may remove server resources",
    "TRACE": "may echo request data and expose sensitive headers",
    "CONNECT": "may establish a tunnel or enable proxy behavior",
    "PATCH": "may partially modify server resources",
}
WEBDAV_METHODS = {
    "ACL",
    "BASELINE-CONTROL",
    "BIND",
    "CHECKIN",
    "CHECKOUT",
    "COPY",
    "LABEL",
    "LOCK",
    "MERGE",
    "MKACTIVITY",
    "MKCALENDAR",
    "MKCOL",
    "MKREDIRECTREF",
    "MKWORKSPACE",
    "MOVE",
    "ORDERPATCH",
    "PROPFIND",
    "PROPPATCH",
    "REBIND",
    "REPORT",
    "SEARCH",
    "UNBIND",
    "UNCHECKOUT",
    "UNLOCK",
    "UPDATE",
    "UPDATEREDIRECTREF",
    "VERSION-CONTROL",
}

# Verification is deliberately allow-listed. Even semantically safe methods can
# trigger application bugs, logging, or rate limits, so opt-in remains required.
SAFE_VERIFY_METHODS = {"GET", "HEAD", "OPTIONS", "PROPFIND", "TRACE"}
RECOGNIZED_METHODS = COMMON_METHODS | set(RISKY_METHODS) | WEBDAV_METHODS
ACTIVE_BLOCKED_METHODS = {
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "CONNECT",
    "ACL",
    "BASELINE-CONTROL",
    "BIND",
    "CHECKIN",
    "CHECKOUT",
    "COPY",
    "LABEL",
    "LOCK",
    "MERGE",
    "MKACTIVITY",
    "MKCALENDAR",
    "MKCOL",
    "MKREDIRECTREF",
    "MKWORKSPACE",
    "MOVE",
    "ORDERPATCH",
    "PROPPATCH",
    "REBIND",
    "UNBIND",
    "UNCHECKOUT",
    "UNLOCK",
    "UPDATE",
    "UPDATEREDIRECTREF",
    "VERSION-CONTROL",
}
SAFE_VERIFY_NOTES = {
    "GET": "defined as safe, but a broken application could still attach side effects",
    "HEAD": "defined as safe and should return headers without a response body",
    "OPTIONS": "requests communication options and should not change server state",
    "PROPFIND": "a read-only WebDAV query; it can expose metadata if authorized",
    "TRACE": "diagnostic and non-mutating, but it may reflect request headers",
}

SENSITIVE_QUERY_KEYS = {
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "key",
    "password",
    "secret",
    "signature",
    "token",
}
SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
}
FORBIDDEN_CUSTOM_HEADERS = {"content-length", "transfer-encoding"}
BASE_HEADER_NAMES = {"accept", "user-agent"}

CHECK_DESCRIPTIONS = (
    "Sent a bodyless OPTIONS request to each supplied URL.",
    "Inspected Allow and Access-Control-Allow-Methods independently.",
    "Classified advertised methods without treating advertisement as exploit evidence.",
    "Compared server-advertised methods with browser CORS method permissions.",
    "Performed only explicitly requested CORS, authentication, and allow-listed verification checks.",
    "Compared only explicitly selected OpenAPI paths; specification paths were never auto-scanned.",
    "Recorded request type, status, timing, declared response size, and relevant headers.",
    "Compared response fingerprints and reported possible intermediary signs only as observations.",
    "Analyzed user-supplied custom method names without sending them unless explicitly enabled.",
    "Did not discover targets or send state-changing methods.",
)
