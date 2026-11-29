"""Integration tests for OpenAPI, CORS, auth comparison, repeats, and CI."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from httpmethodanalyzer.openapi import (
    OpenAPIError,
    load_openapi,
    parse_path_mapping,
    validate_openapi_scope,
)

from .helpers import LocalHTTPServer, ResponseSpec, run_main


class OpenAPITests(unittest.TestCase):
    def test_json_and_yaml_loading_and_explicit_scope(self) -> None:
        document = {
            "openapi": "3.1.0",
            "paths": {"/pets": {"get": {}, "post": {}}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "api.json"
            yaml_path = Path(tmp) / "api.yaml"
            json_path.write_text(json.dumps(document), encoding="utf-8")
            yaml_path.write_text(
                "openapi: 3.1.0\npaths:\n  /pets:\n    get: {}\n    post: {}\n",
                encoding="utf-8",
            )
            self.assertEqual(
                load_openapi(json_path).methods_for("/pets"), ["GET", "POST"]
            )
            self.assertEqual(
                load_openapi(yaml_path).methods_for("/pets"), ["GET", "POST"]
            )
            with self.assertRaises(OpenAPIError):
                validate_openapi_scope(
                    load_openapi(json_path),
                    [parse_path_mapping("/pets")],
                    ["https://example.com/not-pets"],
                )

    def test_openapi_comparison_scans_only_supplied_url(self) -> None:
        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 204, {"Allow": "GET, HEAD, OPTIONS, DELETE"}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "api.yaml"
            report_path = Path(tmp) / "report.json"
            spec_path.write_text(
                "openapi: 3.0.3\npaths:\n  /pets:\n    get: {}\n    post: {}\n  /not-selected:\n    delete: {}\n",
                encoding="utf-8",
            )
            code, stdout, stderr = run_main(
                [
                    server.url,
                    "--openapi",
                    str(spec_path),
                    "--openapi-path",
                    "/pets=/resource",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--no-color",
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(code, 0, stderr)
        self.assertEqual(len(server.requests), 1)
        comparison = report["targets"][0]["openapi_comparisons"][0]
        self.assertTrue(comparison["discrepancy"])
        self.assertEqual(comparison["documented_not_advertised"], ["POST"])
        self.assertEqual(
            comparison["advertised_not_documented"], ["DELETE", "HEAD", "OPTIONS"]
        )
        self.assertNotIn("/not-selected", stdout)
        self.assertIn("OpenAPI comparison", stdout)


class CorsAuthAndRepeatTests(unittest.TestCase):
    def test_cors_preflight_is_bodyless_options_and_is_explained(self) -> None:
        origin = "https://client.example"
        token = "cors-auth-token-must-stay-private"

        def responder(
            method: str, _path: str, headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            response_headers = {"Allow": "GET, OPTIONS, DELETE"}
            if headers.get("Origin"):
                response_headers.update(
                    {
                        "Access-Control-Allow-Origin": headers["Origin"],
                        "Access-Control-Allow-Methods": "GET, DELETE",
                        "Access-Control-Allow-Credentials": "true",
                        "Vary": "Accept-Encoding",
                    }
                )
            return 204, response_headers, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "cors.json"
            html_path = Path(tmp) / "cors.html"
            code, stdout, stderr = run_main(
                [
                    server.url,
                    "--cors-origin",
                    origin,
                    "--cors-method",
                    "DELETE",
                    "--token",
                    token,
                    "--header",
                    "X-Private: private-cors-header",
                    "--repeat",
                    "2",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--html",
                    str(html_path),
                    "--no-color",
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
            html_text = html_path.read_text(encoding="utf-8")

        self.assertEqual(code, 0, stderr)
        self.assertIn("CORS preflight analysis", html_text)
        self.assertIn("Request records", html_text)
        self.assertEqual(len(server.requests), 4)
        self.assertTrue(all(item["method"] == "OPTIONS" for item in server.requests))
        self.assertTrue(all(item["body"] == b"" for item in server.requests))
        self.assertTrue(
            all("Authorization" in item["headers"] for item in server.requests[:2])
        )
        self.assertTrue(
            all("Authorization" not in item["headers"] for item in server.requests[2:])
        )
        self.assertTrue(
            all("X-Private" not in item["headers"] for item in server.requests[2:])
        )
        self.assertNotIn(token, stdout)
        self.assertNotIn(token, json.dumps(report))
        cors = report["targets"][0]["cors"]
        self.assertEqual(cors["origin_result"], "EXACT MATCH")
        self.assertTrue(cors["method_listed"])
        self.assertEqual(cors["group"], "REVIEW RECOMMENDED")
        self.assertIn("permissive CORS response is not proof", stdout)
        requests = report["targets"][0]["requests"]
        self.assertEqual(
            [item["request_type"] for item in requests],
            [
                "OPTIONS_ANALYSIS",
                "OPTIONS_ANALYSIS",
                "CORS_PREFLIGHT",
                "CORS_PREFLIGHT",
            ],
        )
        self.assertTrue(all(item["duration_ms"] is not None for item in requests))

    def test_auth_comparison_never_reports_token_or_attempts_bypass(self) -> None:
        token = "highly-sensitive-auth-token"

        def responder(
            _method: str, _path: str, headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            if headers.get("Authorization") == f"Bearer {token}":
                return 204, {"Allow": "GET, OPTIONS, DELETE"}, b""
            return 401, {"Allow": "OPTIONS"}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "auth.json"
            code, stdout, stderr = run_main(
                [
                    server.url,
                    "--token",
                    token,
                    "--compare-auth",
                    "--repeat",
                    "2",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--no-color",
                ]
            )
            report_text = report_path.read_text(encoding="utf-8")
            report = json.loads(report_text)

        self.assertEqual(code, 0, stderr)
        self.assertEqual(len(server.requests), 4)
        self.assertTrue(all(item["method"] == "OPTIONS" for item in server.requests))
        for output in (stdout, stderr, report_text):
            self.assertNotIn(token, output)
        comparison = report["targets"][0]["authentication_comparison"]
        self.assertEqual(comparison["authenticated_status"], 204)
        self.assertEqual(comparison["anonymous_status"], 401)
        self.assertEqual(comparison["methods_only_authenticated"], ["DELETE", "GET"])
        self.assertIn("does not try", comparison["confidence_note"])
        contexts = [item["auth_context"] for item in report["targets"][0]["requests"]]
        self.assertEqual(
            contexts,
            ["authenticated", "authenticated", "anonymous", "anonymous"],
        )

    def test_inconsistent_repeats_trigger_configurable_ci_exit(self) -> None:
        state = {"count": 0}

        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            state["count"] += 1
            allow = "GET, OPTIONS" if state["count"] % 2 else "GET, HEAD, OPTIONS"
            return 204, {"Allow": allow}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "repeat.json"
            code, stdout, stderr = run_main(
                [
                    server.url,
                    "--repeat",
                    "3",
                    "--fail-on",
                    "inconsistent",
                    "--findings-exit-code",
                    "42",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--no-color",
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(code, 42, stderr)
        consistency = report["targets"][0]["consistency"][0]
        self.assertFalse(consistency["consistent"])
        self.assertIn("Allow", consistency["inconsistent_fields"])
        self.assertEqual(report["summary"]["ci_triggers"], ["inconsistent"])
        self.assertEqual(report["schema_version"], "1.1.0")
        self.assertEqual(report["$schema"], "./report-schema.json")
        self.assertIn("CI finding policy triggered: inconsistent", stdout)


if __name__ == "__main__":
    unittest.main()
