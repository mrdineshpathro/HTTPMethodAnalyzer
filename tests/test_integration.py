"""End-to-end tests using local mock HTTP servers only."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from .helpers import LocalHTTPServer, ResponseSpec, run_main


class LocalServerIntegrationTests(unittest.TestCase):
    @staticmethod
    def method_responder(
        method: str, _path: str, _headers: dict[str, str], _body: bytes
    ) -> ResponseSpec:
        if method == "OPTIONS":
            return (
                204,
                {
                    "Allow": "GET, HEAD, OPTIONS, PUT, DELETE, PROPFIND, BREW",
                    "Access-Control-Allow-Methods": "GET, HEAD, TRACE, DELETE",
                    "Server": "LocalMock/1.0",
                },
                b"",
            )
        if method == "PROPFIND":
            return 207, {}, b"response body deliberately not needed"
        return 200, {}, b"response body deliberately not needed"

    def test_safe_verification_and_all_report_formats(self) -> None:
        token = "super-secret-token-123"
        custom_value = "another-private-value-456"
        with LocalHTTPServer(
            self.method_responder
        ) as server, tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            csv_path = Path(tmp) / "report.csv"
            html_path = Path(tmp) / "report.html"
            code, stdout, stderr = run_main(
                [
                    server.url,
                    "--verify",
                    "GET,HEAD,TRACE,PROPFIND,DELETE",
                    "--token",
                    token,
                    "--header",
                    f"X-Test-Secret: {custom_value}",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(json_path),
                    "--csv",
                    str(csv_path),
                    "--html",
                    str(html_path),
                    "--no-color",
                ]
            )

            self.assertEqual(code, 0, stderr)
            sent_methods = [request["method"] for request in server.requests]
            self.assertEqual(
                sent_methods, ["OPTIONS", "GET", "HEAD", "TRACE", "PROPFIND"]
            )
            self.assertNotIn("DELETE", sent_methods)
            self.assertTrue(all(request["body"] == b"" for request in server.requests))
            self.assertTrue(
                all(
                    request["headers"].get("Authorization") == f"Bearer {token}"
                    for request in server.requests
                )
            )

            json_text = json_path.read_text(encoding="utf-8")
            csv_text = csv_path.read_text(encoding="utf-8")
            html_text = html_path.read_text(encoding="utf-8")
            for output in (stdout, stderr, json_text, csv_text, html_text):
                self.assertNotIn(token, output)
                self.assertNotIn(custom_value, output)

            report = json.loads(json_text)
            self.assertEqual(report["summary"]["target_count"], 1)
            target = report["targets"][0]
            methods = {item["method"]: item for item in target["methods"]}
            self.assertEqual(methods["PUT"]["group"], "POTENTIALLY RISKY")
            self.assertEqual(methods["PROPFIND"]["group"], "REVIEW RECOMMENDED")
            self.assertEqual(methods["BREW"]["classification"], "UNUSUAL")
            self.assertEqual(
                methods["GET"]["sources"],
                ["Allow", "Access-Control-Allow-Methods"],
            )
            verification = {item["method"]: item for item in target["verification"]}
            self.assertEqual(verification["DELETE"]["outcome"], "BLOCKED")
            self.assertEqual(verification["PROPFIND"]["status_code"], 207)
            self.assertIn("advertised_method", csv_text)
            self.assertIn("<!doctype html>", html_text)
            self.assertNotIn("<script", html_text.lower())

    def test_multiple_targets_file_keeps_results_separate(self) -> None:
        def first(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 204, {"Allow": "GET, OPTIONS", "X-First": "yes"}, b""

        def second(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 200, {"Allow": "GET, HEAD, OPTIONS", "X-Second": "yes"}, b""

        with LocalHTTPServer(first) as first_server:  # noqa: SIM117
            with LocalHTTPServer(second) as second_server:
                with tempfile.TemporaryDirectory() as tmp:
                    target_file = Path(tmp) / "authorized.txt"
                    target_file.write_text(
                        f"# explicitly authorized\n{first_server.url}\n{second_server.url}\n",
                        encoding="utf-8",
                    )
                    report_path = Path(tmp) / "batch.json"
                    code, stdout, stderr = run_main(
                        [
                            "--targets-file",
                            str(target_file),
                            "--concurrency",
                            "2",
                            "--rate-limit",
                            "0",
                            "--json",
                            str(report_path),
                            "--no-color",
                        ]
                    )
                    report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(code, 0, stderr)
        self.assertEqual(report["summary"]["target_count"], 2)
        self.assertEqual(len(report["targets"]), 2)
        self.assertEqual(len(first_server.requests), 1)
        self.assertEqual(len(second_server.requests), 1)
        self.assertIn("[progress 1/2]", stdout)
        self.assertIn("[progress 2/2]", stdout)

    def test_cross_host_redirect_requires_opt_in_and_strips_credentials(self) -> None:
        token = "must-not-cross-host"

        def destination(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 204, {"Allow": "GET, OPTIONS"}, b""

        with LocalHTTPServer(destination) as destination_server:
            location = f"http://localhost:{destination_server.port}/final"

            def source(
                _method: str, _path: str, _headers: dict[str, str], _body: bytes
            ) -> ResponseSpec:
                return 302, {"Location": location}, b""

            with LocalHTTPServer(source) as source_server:
                blocked_code, blocked_out, blocked_err = run_main(
                    [
                        source_server.url,
                        "--follow-redirects",
                        "--rate-limit",
                        "0",
                        "--no-color",
                    ]
                )
                allowed_code, allowed_out, allowed_err = run_main(
                    [
                        source_server.url,
                        "--allow-cross-host-redirects",
                        "--token",
                        token,
                        "--header",
                        "X-Private: private-header-value",
                        "--rate-limit",
                        "0",
                        "--no-color",
                    ]
                )

        self.assertEqual(blocked_code, 0, blocked_err)
        self.assertEqual(allowed_code, 0, allowed_err)
        self.assertEqual(len(destination_server.requests), 1)
        received = destination_server.requests[0]["headers"]
        self.assertNotIn("Authorization", received)
        self.assertNotIn("X-Private", received)
        self.assertIn("redirect changed host", blocked_out)
        self.assertIn("FOLLOWED", allowed_out)
        self.assertNotIn(token, allowed_out)

    def test_insecure_mode_has_prominent_warning(self) -> None:
        with LocalHTTPServer(self.method_responder) as server:
            code, stdout, stderr = run_main(
                [server.url, "--insecure", "--rate-limit", "0", "--no-color"]
            )
        self.assertEqual(code, 0, stderr)
        self.assertIn("WARNING: TLS certificate verification is DISABLED", stdout)


if __name__ == "__main__":
    unittest.main()
