# HTTP Method Analyzer

![HTTP Method Analyzer logo](logo.svg)

HTTP Method Analyzer v5 is a safety-focused Python 3 command-line tool for Kali Linux. It passively inspects `OPTIONS` responses, explains advertised and user-supplied methods, compares response fingerprints and local history, supports strictly scoped OpenAPI 3.x, CORS, authentication, repeatability, baseline, and CI workflows, and generates terminal, JSON, CSV, and self-contained HTML dashboard reports.

> **Use only on systems you own or are authorized to test.**

## Creator links

- GitHub: <https://github.com/mrdineshpathro>
- Instagram: <https://www.instagram.com/mr_dineshpatro>
- Support: <https://buymeacoffee.com/mrdineshpathro>

The startup banner preserves these links and displays the authorization notice.

## Safety model

Default operation is passive: the tool sends one bodyless `OPTIONS` request to each URL supplied directly or through an authorized targets file.

The tool does **not**:

- crawl or discover additional URLs;
- infer targets from pages, DNS, certificates, or redirects;
- follow redirects by default;
- follow cross-host redirects without explicit permission;
- send request bodies;
- download response bodies; or
- actively send `PUT`, `PATCH`, `DELETE`, `POST`, `CONNECT`, state-changing WebDAV methods, or unknown methods.

OpenAPI comparison reads only a local file and never turns specification paths into network targets. CORS preflight, authentication comparison, repeated checks, retries, individual method verification, and custom-method transmission each require explicit configuration. Custom methods are validated and classified without being sent by default. Known state-changing methods remain blocked, and unknown methods require both `--verify-custom-methods` and `--allow-unknown-method-verification` before a bodyless request can be sent.

Individual method verification requires explicit `--verify` opt-in and is restricted to:

- `GET`
- `HEAD`
- `OPTIONS`
- `PROPFIND`
- `TRACE`

Unsafe verification selections are shown as `BLOCKED` and are never transmitted. Even semantically safe methods can trigger application bugs, logging, or rate limits, so authorization is always required. `TRACE` may reflect request headers; the analyzer closes its streamed response without reading or reporting the body.

## Features

### Passive method analysis

- Inspects `Allow` and `Access-Control-Allow-Methods` independently.
- Shows every header that advertised each method.
- Identifies agreement and discrepancies between the two headers.
- Explains why server method advertisement and browser CORS permissions are different signals.
- Handles missing, malformed, contradictory, and HTTP error responses cautiously.

### Finding groups

| Group | Meaning |
| --- | --- |
| `INFORMATIONAL` | Expected methods or contextual observations that help explain the response. |
| `REVIEW RECOMMENDED` | Unusual methods, WebDAV methods, missing advertisements, or header discrepancies that deserve configuration review. |
| `POTENTIALLY RISKY` | Methods such as `PUT`, `DELETE`, `PATCH`, `TRACE`, or `CONNECT` that can expose more sensitive capabilities if usable. Advertisement alone is not evidence of a vulnerability. |

Method classifications remain available as `COMMON`, `UNUSUAL`, `WEBDAV`, and `POTENTIALLY RISKY`.

### Baseline comparison

- Saves a credential-safe baseline in JSON.
- Compares current observations with a previous baseline.
- Highlights:
  - methods that appeared or disappeared;
  - response header names that appeared or disappeared;
  - changes specifically within `Allow`;
  - changes specifically within `Access-Control-Allow-Methods`; and
  - response status changes.
- Detects newly supplied and no-longer-supplied targets.
- Does not infer method or header disappearance when the current `OPTIONS` request failed.
- Supports `--fail-on-change` for controlled automation.

Baseline files store response header **names**, not arbitrary response header values. Concrete method lists from the two analyzed method headers are stored for comparison. Authorization and custom request-header values are never stored.

### Authorized multi-target scanning

- Accepts one positional URL, one or more `--targets-file` files, or both.
- Ignores blank lines and lines beginning with `#`.
- Deduplicates exact URLs while preserving input order.
- Uses conservative concurrency: two workers by default, configurable from 1 to 10.
- Applies one global, thread-safe minimum interval between all outgoing requests.
- Keeps results separate for every target in terminal and report output.
- Shows progress by default for multiple targets.

### Explicit OpenAPI comparison

- Loads local OpenAPI 3.x JSON or YAML with safe parsing.
- Requires one or more explicit `--openapi-path` selections.
- Compares documented operations with the methods advertised by the already supplied target URL.
- Supports template-to-concrete mappings such as `/users/{id}=/users/123`.
- Never scans every path in a specification and never follows external `$ref` files.
- Reports documentation drift as an observation requiring review, not as a confirmed vulnerability.

### Optional CORS and authentication checks

- Sends a browser-style CORS preflight `OPTIONS` only when both `--cors-origin` and `--cors-method` are supplied.
- Analyzes `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Credentials`, and `Vary`.
- Strips authentication from the preflight request.
- Compares authenticated and anonymous `OPTIONS` responses only with `--compare-auth` and a supplied token.
- Never mutates, guesses, or bypasses credentials.

### Response fingerprint observations

- Compares statuses, selected response headers, declared `Content-Length`, approximate response-header bytes, and elapsed timings across completed checks.
- Records varying fields without downloading response bodies.
- Notes headers commonly associated with proxies, CDNs, caches, or WAFs only as **observations**. A header name or value is never treated as confirmed product attribution.
- Uses cautious confidence language because load balancing, caching, authentication, and deployment timing can change a fingerprint.

### Custom method analysis

- Validates user-supplied method tokens and labels them recognized or unknown.
- Classifies and compares custom methods with advertised methods without transmitting them by default.
- Requires `--verify-custom-methods` before eligible bodyless custom checks are sent.
- Requires the additional `--allow-unknown-method-verification` opt-in for unknown names.
- Always blocks known state-changing methods such as `POST`, `PUT`, `PATCH`, `DELETE`, and state-changing WebDAV methods.

### Reproducibility and automation

- Records every request type, attempt number, auth context, status, timing, relevant response headers, declared response size, response-header size, and retry metadata.
- Repeats passive, CORS, and authentication checks from 1 to 5 times with `--repeat`.
- Optionally retries safe requests with bounded exponential backoff, global rate limiting, and `Retry-After` handling for HTTP 429.
- Identifies changing fingerprint fields and adds confidence notes and manual-review recommendations.
- Supports CI policies for review, risky, OpenAPI, CORS, authentication, inconsistency, fingerprints, and custom methods.
- Uses a configurable findings exit code from 6 to 125.
- Stops cooperatively on Ctrl+C, preserves completed targets, writes requested reports/history, and exits `130`.

### Reporting, history, and operations

- Readable grouped terminal output.
- Structured JSON report with schema version `1.1.0` and [`report-schema.json`](report-schema.json).
- Row-oriented CSV report.
- Self-contained HTML report with a summary dashboard, embedded CSS, and no remote scripts, fonts, or assets.
- Local SQLite scan history with advertised-method/header trends, filtering, deletion, and JSON/CSV export.
- UTC scan and report timestamps.
- Tested URL, response status, check descriptions, redirect decisions, findings, verification interpretations, fingerprints, retry data, and baseline changes.
- Methodology and limitations in terminal, JSON, CSV, and HTML output.
- Configurable timeouts, explicit HTTP(S) proxy, custom CA bundle, and insecure TLS mode.
- Standard-library logging with configurable level and optional log file.
- Redaction of authorization values, tokens, proxy credentials, sensitive query values, custom request-header values, and other supplied secrets before logs, reports, history, or exports are written.

## Understanding `Allow` and CORS

`Allow` is a server or resource advertisement. It describes methods the responder claims are allowed for the requested resource and is commonly returned by `OPTIONS` or `405 Method Not Allowed` responses.

`Access-Control-Allow-Methods` is part of browser CORS policy. It describes which methods a browser may use for a matching cross-origin request. It does not enable the method on the server, does not prove the method works, and does not restrict non-browser clients by itself.

The headers can differ legitimately because they answer different questions. A discrepancy is grouped as **review recommended**, not called a vulnerability.

## Analysis limitations

An `OPTIONS` response can be incomplete, inaccurate, path-specific, authentication-dependent, cached, or generated by a reverse proxy rather than the application. A missing header does not prove that no methods are supported.

An advertised method does **not** prove that:

- the server will execute its intended behavior;
- an unauthenticated or unauthorized user can use it;
- another URL has the same configuration;
- a browser is allowed to use it cross-origin;
- a non-browser client is blocked by CORS; or
- a vulnerability exists.

Baseline differences show changed observations, not necessarily changed origin-server behavior. Load balancers, authentication, intermediaries, deployment timing, and failed scans can all affect results.

OpenAPI differences can result from stale documentation, server-generated `OPTIONS`, gateway methods, implicit `HEAD`/`OPTIONS`, authentication, or unresolved `$ref` path items. Agreement does not prove implementation or authorization correctness.

A permissive CORS response alone does not prove exploitability. A real issue generally also requires an attacker-controlled permitted origin, browser-sent credentials when relevant, and sensitive content that JavaScript can read. One supplied Origin cannot establish arbitrary Origin reflection.

Authentication comparison checks only the supplied token and an anonymous request. Matching `OPTIONS` responses do not prove protected operations are anonymously accessible, and different responses do not prove a bypass. The tool does not mutate tokens or attempt alternate identities.

Repeated agreement improves reproducibility for the observed interval but cannot guarantee future consistency. Variation can come from load balancing, caches, deployments, or intermediaries and needs manual review. Fingerprint indicators are metadata observations, not proof that a particular proxy, CDN, cache, WAF, or origin generated the response. Declared sizes can be absent or inaccurate, header-byte counts are approximate, and timing is environment-dependent.

Retries improve resilience but can increase traffic and repeat application-visible reads. They are disabled by default, bounded when enabled, and never make status-only conclusions authoritative. History and trend output records what this client observed at specific times; it does not prove when or where a remote configuration changed.

## Interpreting opt-in verification

| Result | What it can suggest | What it cannot establish |
| --- | --- | --- |
| `2xx` | A responder returned success to the minimal bodyless request. | That method-specific functionality occurred, that access was unauthorized, or that a generic fallback did not answer. |
| `207` for `PROPFIND` | WebDAV handling is likely present at that URL. | Unauthorized metadata access or a WebDAV vulnerability. The body is not downloaded. |
| `3xx` | Redirect behavior occurred. | Method support at the destination. |
| `400`, `409`, `415`, `422` | The minimal request was considered invalid or incomplete. | Lack of method support; a required body or precondition is intentionally omitted. |
| `401`, `403` | Access control handled or rejected the request. | Whether another authorized identity can use the method. |
| `404` | No matching resource was reported. | Server-wide support or lack of support. |
| `405` | This request context reported the method as disallowed. | Behavior on another path, with other authentication, or behind another intermediary. |
| `501` | The responding layer reported the method as unimplemented. | Behavior on a different layer or endpoint. |
| Timeout or connection error | No usable response was received. | Anything conclusive about method support. |
| `BLOCKED` | The user selected a method outside the safe verification allow-list. | No request was sent, so nothing about remote support was tested. |

**Status codes alone cannot conclusively confirm method support.**

## Requirements

- Python 3.8 or newer
- `requests` 2.31 or newer
- `PyYAML` 6.0.1 or newer for OpenAPI YAML files

## Installation on Kali Linux

Use a virtual environment to avoid Kali's externally managed Python restrictions:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv

git clone https://github.com/mrdineshpathro/HTTPMethodAnalyzer.git
cd HTTPMethodAnalyzer

python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
```

Alternatively, install the runtime dependency from Kali packages:

```bash
sudo apt install -y python3-requests python3-yaml
```

Make the entry script executable if desired:

```bash
chmod +x http_method_analyzer.py
```

## Basic usage

Analyze one authorized URL:

```bash
python3 http_method_analyzer.py https://example.com/api/
```

Show complete help and built-in examples:

```bash
python3 http_method_analyzer.py --help
```

The default timeout is 10 seconds, concurrency is 2, the global minimum request interval is 0.5 seconds, and retries are disabled. A single target still uses only one worker.

## Reusable YAML configuration

Copy [`config.example.yaml`](config.example.yaml) and keep an authorized scan profile under local access control:

```yaml
config_version: 1

targets:
  - https://api.example.com/

timeout: 10
concurrency: 2
rate_limit: 1.0
retries: 0
retry_backoff: 0.5
repeat: 1
follow_redirects: false
allow_cross_host_redirects: false
insecure: false

headers:
  Accept-Language: en

verification_methods: []
custom_methods:
  - GET
  - PROPFIND
  - BREW
verify_custom_methods: false
allow_unknown_method_verification: false

history_db: ./http-method-history.sqlite3
json_report: ./report.json
html_report: ./report.html
```

Run the reusable profile:

```bash
python3 http_method_analyzer.py --config authorized-scan.yaml
```

Override selected values explicitly on the command line:

```bash
python3 http_method_analyzer.py \
  --config authorized-scan.yaml \
  --timeout 5 \
  --retries 1 \
  --json one-off-report.json
```

Configuration is loaded with PyYAML safe parsing, requires `config_version: 1`, rejects unknown keys, and passes values through the same validation used by CLI arguments. Paths in YAML are resolved relative to the configuration file. An explicit positional target or `--targets-file` defines the target scope instead of YAML `targets`/`targets_files`; other explicitly supplied CLI options override matching YAML settings.

Never store a token directly in YAML: the `token` key is rejected. If authentication is required, reference a protected `token_file` or supply `--token-file` on the command line. Keep configuration files private because custom header values can still be sensitive even though outputs redact them.

## Multiple authorized targets

Create `authorized-targets.txt`:

```text
# Only URLs covered by written authorization
https://app.example.com/
https://api.example.com/v1/
https://dav.example.com/shared/
```

Scan the file conservatively:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --concurrency 2 \
  --rate-limit 1.0
```

Combine a positional target and multiple files:

```bash
python3 http_method_analyzer.py https://example.com/ \
  --targets-file authorized-targets.txt \
  --targets-file additional-authorized-targets.txt
```

Disable progress messages or force them for a single target:

```bash
python3 http_method_analyzer.py --targets-file authorized-targets.txt --no-progress
python3 http_method_analyzer.py https://example.com/ --progress
```

`--rate-limit` is a global minimum interval between request starts across all workers, not a per-worker delay. Set it to `0` only when the authorized environment can safely handle unrestricted scheduling.

## Save and compare baselines

Save the first observation:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --save-baseline baseline.json
```

Compare later:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --compare-baseline baseline.json
```

Compare and update the same baseline after it has been loaded:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --compare-baseline baseline.json \
  --save-baseline baseline.json
```

Use baseline drift as an explicit automation signal:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --compare-baseline baseline.json \
  --fail-on-change
```

`--fail-on-change` returns exit code `5` when differences are found. It must be used with `--compare-baseline`.

## OpenAPI 3.x comparison

OpenAPI comparison never selects network targets. Supply the exact URL to scan and explicitly name the matching specification path:

```bash
python3 http_method_analyzer.py https://api.example.com/pets \
  --openapi openapi.yaml \
  --openapi-path /pets
```

JSON specifications are supported the same way:

```bash
python3 http_method_analyzer.py https://api.example.com/orders \
  --openapi openapi.json \
  --openapi-path /orders \
  --json openapi-comparison.json
```

For a templated specification path, explicitly map it to the concrete path of a supplied target URL:

```bash
python3 http_method_analyzer.py https://api.example.com/users/123 \
  --openapi openapi.yaml \
  --openapi-path '/users/{userId}=/users/123'
```

Each request path must exactly match the path of a URL supplied positionally or through `--targets-file`. A specification path that was not selected is not scanned or compared. The tool does not follow external `$ref` files or generate concrete values for templates.

Interpretation:

- **Documented but not advertised:** the `OPTIONS` response may be incomplete, authentication-dependent, or generated by another layer; this does not prove the operation is absent.
- **Advertised but not documented:** documentation may be stale, or an infrastructure method such as `HEAD` or `OPTIONS` may be implicit; this does not prove unauthorized access.
- **Sets match:** documentation and advertisement agreed for one observation; this does not prove correct behavior, authorization, or security.

## Explicit CORS preflight analysis

Send a bodyless CORS preflight `OPTIONS` for one supplied Origin and requested method:

```bash
python3 http_method_analyzer.py https://api.example.com/data \
  --cors-origin https://client.example \
  --cors-method GET
```

The request adds:

```text
Origin: https://client.example
Access-Control-Request-Method: GET
```

The tool analyzes:

- `Access-Control-Allow-Origin`
- `Access-Control-Allow-Methods`
- `Access-Control-Allow-Credentials`
- `Vary`

The preflight uses only the analyzer's baseline headers plus the explicit CORS headers; configured authentication and custom headers are not forwarded into this check. Naming `DELETE` as the requested preflight method still sends only `OPTIONS`; the tool never sends `DELETE`.

Important interpretations:

- `Access-Control-Allow-Origin: *` can permit non-credentialed browser reads when the rest of the exchange succeeds, but does not alone prove sensitive data exposure.
- An exact Origin match proves only that the supplied Origin matched this response. One check cannot establish arbitrary Origin reflection.
- `Access-Control-Allow-Credentials: true` matters only with a permitted Origin, browser-sent credentials, and a sensitive readable response.
- Wildcard Origin plus credentials is rejected for credentialed reads by conforming browsers; it is not automatic proof of compromise.
- Missing `Vary: Origin` is a review item only when responses actually vary by Origin and shared caches are relevant.

## Explicit authentication comparison

Compare the user-supplied token context with an anonymous `OPTIONS` request:

```bash
chmod 600 token.txt
python3 http_method_analyzer.py https://api.example.com/private \
  --token-file token.txt \
  --compare-auth
```

`--compare-auth` requires `--token` or `--token-file`. The tool:

1. sends the normal `OPTIONS` analysis with the supplied token;
2. sends a separate `OPTIONS` request with sensitive authentication headers removed;
3. compares status, advertised methods, and relevant headers; and
4. records observations and manual-review recommendations.

It does not modify the token, guess credentials, attempt alternate schemes, or bypass authentication. The token is never printed or serialized. Use a token file to avoid exposing it through shell history or the process list.

## Repeated checks and confidence

Repeat passive `OPTIONS`, CORS preflight, and anonymous authentication-comparison requests up to five times:

```bash
python3 http_method_analyzer.py https://api.example.com/ \
  --repeat 3 \
  --rate-limit 1.0 \
  --json reproducibility.json
```

The global rate limiter applies between every request across all concurrent workers. Method verification requests are not repeated automatically because they are a separate explicit check.

Each request record includes:

- request type;
- HTTP method;
- attempt number;
- tested URL;
- authentication context label;
- response status;
- elapsed milliseconds;
- relevant response headers;
- declared body size and approximate response-header bytes;
- retry count, triggering statuses, and applied delays; and
- a redacted error when applicable.

If statuses or relevant headers differ, the result is `REVIEW RECOMMENDED`. Consistent repeats increase confidence that the observation was reproducible during that short interval, but do not guarantee future behavior.

## Fingerprint comparison

Fingerprinting is generated from checks that were already authorized; it does not add an independent discovery pass. Repeating the passive check provides a useful comparison set:

```bash
python3 http_method_analyzer.py https://api.example.com/ \
  --repeat 3 \
  --rate-limit 1.0 \
  --json fingerprint.json \
  --html fingerprint.html
```

The report compares response statuses, selected headers, declared `Content-Length`, approximate header bytes, and timings. It also lists varying fields. Headers such as `Via`, cache metadata, and vendor-shaped request identifiers may support an intermediary observation, but the output deliberately labels these as observations rather than confirmed proxy/CDN/WAF attribution.

## CI finding policies

Select one or more finding categories that should produce a non-zero configurable exit code:

```bash
python3 http_method_analyzer.py https://api.example.com/ \
  --repeat 3 \
  --fail-on inconsistent \
  --fail-on risky \
  --findings-exit-code 42 \
  --json ci-report.json
```

Supported `--fail-on` values:

| Value | Trigger |
| --- | --- |
| `review` | Any `REVIEW RECOMMENDED` method or analysis note. |
| `risky` | Any `POTENTIALLY RISKY` advertised method. |
| `openapi` | A documented/advertised method discrepancy. |
| `cors` | CORS analysis grouped as review recommended. |
| `auth` | Authenticated and anonymous observations differ or one is unavailable. |
| `inconsistent` | Repeated statuses or relevant headers differ, or an attempt fails. |
| `fingerprint` | Response fingerprint fields vary or an intermediary-related observation is recorded. |
| `custom` | A custom method is advertised, unknown, potentially risky, or actively checked. |
| `any` | Enables every category above. |

The findings exit code must be from `6` to `125`; the default is `6`. CI policy changes process behavior only—it does not relabel an observation as a vulnerability.

## Opt-in method verification

Verify selected allow-listed methods:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  --verify GET,HEAD,OPTIONS
```

The option is repeatable:

```bash
python3 http_method_analyzer.py https://example.com/webdav/ \
  --verify HEAD \
  --verify PROPFIND
```

Unsafe selections remain blocked:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  --verify GET,PUT,DELETE
```

Only `OPTIONS` and the explicitly selected `GET` verification are sent. `PUT` and `DELETE` are reported as `BLOCKED`. An allow-listed selection does not need to appear in the advertised headers; this can expose incomplete advertisements, but its response status remains inconclusive on its own.

## User-supplied custom methods

Classify valid method names and compare them with the advertised headers without transmitting them:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  --custom-methods GET,PROPFIND,BREW,DELETE \
  --json custom-methods.json
```

The report marks recognized methods, unknown extensions, advertisements, risk groups, and the active outcome. The only request in this default example is `OPTIONS`.

Explicitly send only eligible recognized custom methods as bodyless requests:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  --custom-methods GET,PROPFIND,DELETE \
  --verify-custom-methods
```

`GET` and `PROPFIND` may be sent; `DELETE` remains `BLOCKED`. To test an unknown extension, both opt-ins are required:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  --custom-methods BREW \
  --verify-custom-methods \
  --allow-unknown-method-verification
```

Unknown methods can have unexpected semantics on custom servers. The second opt-in confirms only transmission intent; it does not make the request intrinsically safe. Known state-changing methods remain blocked regardless, every active request is bodyless, and status codes remain observations rather than proof of method support or vulnerability.

## Custom headers and authentication

Add custom request headers:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  -H 'Accept-Language: en' \
  -H 'X-Environment: staging'
```

`Content-Length` and `Transfer-Encoding` custom headers are blocked so requests remain bodyless.

Use a token directly:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  --token 'YOUR_TOKEN'
```

The default header is `Authorization: Bearer YOUR_TOKEN`. Change the scheme when required:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  --auth-scheme Token \
  --token 'YOUR_TOKEN'
```

Prefer a protected token file so the token is not placed in shell history or the process list:

```bash
chmod 600 token.txt
python3 http_method_analyzer.py https://example.com/api/ \
  --token-file token.txt \
  --verify HEAD
```

A custom `Authorization` header can be supplied with `-H`, but it cannot be combined with token options. Authentication and custom request-header values are hidden from terminal, JSON, CSV, HTML, baseline, log, SQLite history, and history-export output.

For a browser-style CORS preflight context, add its headers explicitly:

```bash
python3 http_method_analyzer.py https://example.com/api/ \
  -H 'Origin: https://app.example.com' \
  -H 'Access-Control-Request-Method: GET'
```

This remains an `OPTIONS`-only scan unless `--verify` is also provided.

## Proxy, timeout, rate, and TLS

Use an explicit HTTP(S) proxy:

```bash
python3 http_method_analyzer.py https://example.com/ \
  --proxy http://127.0.0.1:8080
```

Environment proxies and netrc credentials are not imported automatically. Proxy details and embedded credentials are redacted.

Configure timeout and global request interval:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --timeout 5 \
  --rate-limit 1.5 \
  --concurrency 2
```

Retries are disabled by default. Enable a bounded number only for an authorized environment:

```bash
python3 http_method_analyzer.py https://api.example.com/ \
  --retries 2 \
  --retry-backoff 0.5 \
  --rate-limit 1.0
```

`--retries` accepts `0` through `5`. The delay doubles after each retry and remains subject to the existing global rate limiter. A valid HTTP 429 `Retry-After` value is honored, capped at 60 seconds; transient `429`, `502`, `503`, and `504` responses and request errors are retryable only for the analyzer's non-state-changing method set. State-changing requests are never made retryable. Reports record retry counts, triggering HTTP statuses, and applied delays.

Press Ctrl+C once to request cooperative cancellation. The analyzer stops scheduling useful follow-up work, waits for in-flight requests to end within their configured timeout, preserves completed targets, writes requested reports and SQLite history for them, and exits `130`.

TLS certificates are verified by default. Use a custom CA bundle:

```bash
python3 http_method_analyzer.py https://internal.example/ \
  --ca-bundle /path/to/internal-ca.pem
```

Explicitly disable verification only when the risk is understood:

```bash
python3 http_method_analyzer.py https://192.0.2.10/ --insecure
```

`--insecure` prints a prominent warning that authenticity cannot be verified.

## Redirect scope

Redirects are not followed by default. Follow only while the hostname remains unchanged:

```bash
python3 http_method_analyzer.py http://example.com/ --follow-redirects
```

Explicitly permit a different hostname:

```bash
python3 http_method_analyzer.py https://example.com/ \
  --allow-cross-host-redirects
```

Cross-host permission implies redirect following. Authentication and all custom headers are stripped whenever host, scheme, or port changes. A `303` is not followed for methods other than `GET` and `HEAD`, because it would change the method and invalidate the analysis.

The tool does not add a redirect destination to the target list. It follows only that request chain under the configured policy. Confirm every possible destination is within authorized scope before enabling cross-host redirects.

## Local SQLite history and trends

Store each completed target observation in a local SQLite database:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --history-db ./http-method-history.sqlite3
```

Show chronological records and changes between consecutive observations:

```bash
python3 http_method_analyzer.py \
  --history-db ./http-method-history.sqlite3 \
  --history-show
```

Filter display or export to one exact stored target URL:

```bash
python3 http_method_analyzer.py \
  --history-db ./http-method-history.sqlite3 \
  --history-show \
  --history-target https://api.example.com/
```

Export all records and computed trends as JSON, or choose CSV by using a `.csv` suffix:

```bash
python3 http_method_analyzer.py \
  --history-db ./http-method-history.sqlite3 \
  --history-export history.json

python3 http_method_analyzer.py \
  --history-db ./http-method-history.sqlite3 \
  --history-export history.csv
```

Delete one target's records or clear the database intentionally:

```bash
python3 http_method_analyzer.py \
  --history-db ./http-method-history.sqlite3 \
  --history-delete target \
  --history-target https://api.example.com/

python3 http_method_analyzer.py \
  --history-db ./http-method-history.sqlite3 \
  --history-delete all
```

History stores timestamps, redacted target URLs, success/status observations, advertised methods, response-header names, and redacted fingerprint metadata. Trends show appeared/disappeared methods and header names plus status changes. History actions run without a network scan. Protect the database as local assessment data; redaction reduces accidental disclosure but is not a substitute for filesystem permissions and an appropriate retention policy.

## JSON, CSV, and self-contained HTML

Generate all report formats:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --compare-baseline baseline.json \
  --json report.json \
  --csv report.csv \
  --html report.html
```

Reports include:

- UTC generation and per-target timestamps;
- tested and final URL;
- response status, elapsed request timing, retry metadata, and response-size metadata;
- request type, attempt, auth context, and relevant response headers;
- checks performed;
- method source headers;
- finding groups and descriptions;
- endpoint/CORS header discrepancy analysis;
- explicit CORS preflight analysis;
- authenticated/anonymous comparison;
- selected OpenAPI path comparisons;
- repeatability confidence and recommendations;
- custom-method recognized/unknown classification and active outcomes;
- response fingerprint comparisons and observation-only intermediary indicators;
- methodology, limitations, and CI policy triggers;
- redirect decisions;
- opt-in verification interpretations;
- target-specific errors; and
- baseline changes.

The JSON report declares `schema_version: "1.1.0"` and references [`report-schema.json`](report-schema.json), a Draft 2020-12 JSON Schema. Unknown additive properties are allowed for forward compatibility. Automation should check both `schema_version` and the tool version before relying on optional fields.

The HTML report embeds all styling and has no remote assets or scripts. Its summary dashboard shows target, request, finding, fingerprint-observation, custom-method, and retry totals before the detailed per-target sections. Sensitive values are scrubbed before serialization. CSV uses record types including `methodology`, `limitation`, `request`, `advertised_method`, `analysis_note`, `consistency`, `custom_method`, `response_fingerprint`, `openapi_comparison`, `cors_analysis`, `authentication_comparison`, `verification`, and `baseline_change`.

## Logging

Show operational logs on stderr:

```bash
python3 http_method_analyzer.py https://example.com/ --log-level INFO
```

Write logs to a file:

```bash
python3 http_method_analyzer.py \
  --targets-file authorized-targets.txt \
  --log-level DEBUG \
  --log-file analyzer.log
```

Logs describe target progress and request outcomes without recording request-header values or credentials. The same redaction pipeline protects terminal output, JSON/CSV/HTML reports, baselines, SQLite history, and history exports: supplied secret values are replaced, sensitive URL query values are masked, proxy credentials are hidden, and authorization headers are never serialized. Do not treat redaction as permission to share assessment output broadly; URLs and non-secret observations may still be sensitive.

## Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | All supplied targets received an analyzable `OPTIONS` response and requested outputs were written. |
| `2` | Command-line/configuration validation failed, or one or more targets did not receive an `OPTIONS` response. |
| `3` | Scanning completed, but requested report, baseline, or history output could not be written. |
| `4` | A comparison baseline could not be read or validated. |
| `5` | `--fail-on-change` was supplied and baseline differences were found. |
| `6` by default, configurable `6–125` | One or more explicit `--fail-on` finding policies were triggered. |
| `130` | Interrupted with Ctrl+C after preserving completed target reports/history when possible. |

A per-method verification error is recorded for that method and does not discard a successful passive `OPTIONS` analysis. Output-write and target failures take precedence over finding-policy exit codes.

## Troubleshooting

### OpenAPI path was rejected

The request side of each `--openapi-path` mapping must exactly match the path of an explicitly supplied URL. For a templated operation, use a mapping:

```bash
python3 http_method_analyzer.py https://api.example.com/users/123 \
  --openapi openapi.yaml \
  --openapi-path '/users/{id}=/users/123'
```

The parser supports OpenAPI 3.x JSON and YAML. OpenAPI 2.0 documents and external `$ref` path items are not resolved.

### CORS headers are absent

Many servers return CORS headers only when a recognized `Origin` and `Access-Control-Request-Method` are present. Use both CORS options. An absent header is still context-specific and is not proof that every origin or route is denied.

### Authenticated and anonymous responses match

Public or generic `OPTIONS` handlers commonly return the same result regardless of authentication. This does not prove that `GET`, `POST`, or other protected operations are anonymous. Review actual authorization separately with approved test identities.

### Repeated checks are inconsistent

Inspect individual request records, timing, status, and relevant headers. Load balancers, caches, rate limits, deployments, and gateways can produce variation. Increase `--rate-limit` before repeating; do not increase concurrency merely to reproduce instability.

### YAML dependency error

Install all declared dependencies inside the active environment:

```bash
python3 -m pip install -r requirements.txt
```

### TLS verification fails

Prefer `--ca-bundle` with the correct authorized CA. Use `--insecure` only when the certificate risk is understood; the tool prints a prominent warning.

## Migrating from v4 to v5

1. Update the checkout and reinstall `requirements.txt`. PyYAML is now used for reusable analyzer configuration as well as local OpenAPI YAML parsing.
2. Existing v4 command lines remain valid. Default behavior is still one bodyless `OPTIONS` request per supplied target, redirects remain off, retries remain `0`, and no SQLite database is created unless `--history-db` is configured.
3. Existing baseline schema version `1` remains supported. JSON **report** consumers must accept report schema `1.1.0` instead of `1.0.0` and should account for additive custom-method, fingerprint, retry, size, methodology, and limitation fields.
4. Move repeatable non-secret settings into [`config.example.yaml`](config.example.yaml) if desired. Keep tokens out of YAML; use a protected `token_file` or `--token-file`. Explicit CLI arguments continue to win over configured values.
5. Use `--custom-methods` for analysis-only custom names. It does not transmit them. Transmission requires `--verify-custom-methods`; unknown names require the second opt-in, and known state-changing methods remain blocked.
6. Choose and protect a local `--history-db` path if retention is wanted. History is not imported from v4 baselines and is never uploaded automatically.
7. Review CI rules before enabling the new `fingerprint` or `custom` `--fail-on` categories. Existing categories and exit-code behavior are unchanged.

## Automated tests

The test suite uses loopback-only local mock servers and requires no internet access. It covers:

- header parsing and source attribution;
- method classifications and grouped analysis;
- `Allow` versus CORS discrepancy explanations;
- safe bodyless verification and blocking of `DELETE`;
- redaction across terminal, JSON, CSV, and HTML;
- separate concurrent multi-target results;
- redirect scope and credential stripping;
- baseline method, header, and status changes;
- JSON and YAML OpenAPI loading with explicitly scoped comparisons;
- CORS preflight analysis without sending the requested state-changing method;
- authenticated/anonymous comparison with token redaction;
- repeated-check inconsistency detection and configurable CI exits;
- validated YAML configuration and CLI precedence;
- analysis-only and double-opt-in custom-method safety;
- response fingerprints and HTML dashboard generation;
- bounded HTTP 429 retry metadata;
- SQLite history trends, export, deletion, and secret redaction;
- interrupted-scan preservation of completed report/history output;
- report schema metadata and methodology/limitations;
- `--fail-on-change`; and
- prominent insecure TLS warnings.

Run it with:

```bash
python3 -m unittest discover -v
```

Optional development checks:

```bash
ruff check .
ruff format --check .
```

## Project structure

```text
HTTPMethodAnalyzer/
├── http_method_analyzer.py          # Executable CLI entry point
├── httpmethodanalyzer/
│   ├── __init__.py                  # Package metadata
│   ├── analysis.py                  # Header parsing and method classification
│   ├── cli.py                       # CLI/config wiring and terminal output
│   ├── configuration.py             # Strict reusable YAML configuration
│   ├── constants.py                 # Banner, safety policy, method sets
│   ├── extended_analysis.py         # CORS, auth, repeatability interpretation
│   ├── fingerprinting.py            # Metadata comparison and observations
│   ├── history.py                   # Redacted local SQLite history/trends
│   ├── models.py                    # Typed shared data models
│   ├── openapi.py                   # Safe local OpenAPI parsing/comparison
│   ├── reporting.py                 # Baselines plus JSON, CSV, HTML reports
│   ├── scanner.py                   # Cooperative single/multi-target scans
│   ├── security.py                  # Comprehensive redaction and safe URLs
│   └── transport.py                 # Rate limiting, retries, redirects, timing
├── tests/
│   ├── helpers.py                   # Local recording HTTP server
│   ├── test_advanced_features.py    # OpenAPI, CORS, auth, repeat, CI tests
│   ├── test_baseline.py             # Baseline integration tests
│   ├── test_http_method_analyzer.py # Unit tests
│   ├── test_integration.py          # End-to-end local-server tests
│   └── test_v5_features.py          # Config, methods, retry, history tests
├── config.example.yaml              # Reusable safe-default configuration
├── report-schema.json               # JSON report schema, version 1.1.0
├── requirements.txt
├── logo.svg
├── LICENSE
└── README.md
```

## License

Licensed under the [MIT License](LICENSE).

> **Use only on systems you own or are authorized to test.**
