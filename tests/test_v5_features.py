"""Tests for configuration, custom methods, retries, fingerprinting, and history."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from httpmethodanalyzer.configuration import (
    ConfigurationFileError,
    load_yaml_configuration,
)
from httpmethodanalyzer.history import history_trends, read_history
from httpmethodanalyzer.models import HTTPResult, TargetScanResult
from httpmethodanalyzer.scanner import ScanCancelled, ScanInterrupted, scan_targets

from .helpers import LocalHTTPServer, ResponseSpec, run_main


class ConfigurationFileTests(unittest.TestCase):
    def test_yaml_configuration_and_cli_override(self) -> None:
        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 204, {"Allow": "GET, OPTIONS, BREW"}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "scan.yaml"
            config_report = Path(tmp) / "from-config.json"
            cli_report = Path(tmp) / "from-cli.json"
            config_path.write_text(
                "\n".join(
                    [
                        "config_version: 1",
                        "targets:",
                        f"  - {server.url}",
                        "timeout: 2",
                        "rate_limit: 0",
                        "custom_methods:",
                        "  - BREW",
                        "headers:",
                        "  X-Config-Test: enabled",
                        f"json_report: {config_report.name}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            code, stdout, stderr = run_main(
                [
                    "--config",
                    str(config_path),
                    "--timeout",
                    "3",
                    "--json",
                    str(cli_report),
                    "--no-color",
                ]
            )
            report = json.loads(cli_report.read_text(encoding="utf-8"))

        self.assertEqual(code, 0, stderr)
        self.assertFalse(config_report.exists())
        self.assertEqual(report["configuration"]["timeout_seconds"], 3.0)
        self.assertEqual(report["configuration"]["custom_methods"], ["BREW"])
        self.assertIn("X-Config-Test", report["configuration"]["custom_header_names"])
        self.assertIn("Timeout:            3 seconds", stdout)

    def test_unknown_and_secret_yaml_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unknown = Path(tmp) / "unknown.yaml"
            unknown.write_text("config_version: 1\nmade_up: true\n", encoding="utf-8")
            with self.assertRaises(ConfigurationFileError):
                load_yaml_configuration(unknown)
            secret = Path(tmp) / "secret.yaml"
            secret.write_text(
                "config_version: 1\ntoken: do-not-store\n", encoding="utf-8"
            )
            with self.assertRaises(ConfigurationFileError):
                load_yaml_configuration(secret)


class CustomMethodsAndFingerprintTests(unittest.TestCase):
    def test_custom_methods_default_to_analysis_only(self) -> None:
        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 204, {"Allow": "GET, OPTIONS, DELETE, BREW"}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "methods.json"
            code, stdout, stderr = run_main(
                [
                    server.url,
                    "--custom-methods",
                    "GET,DELETE,BREW",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--no-color",
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(code, 0, stderr)
        self.assertEqual([item["method"] for item in server.requests], ["OPTIONS"])
        methods = {
            item["method"]: item for item in report["targets"][0]["custom_methods"]
        }
        self.assertTrue(methods["GET"]["recognized"])
        self.assertFalse(methods["BREW"]["recognized"])
        self.assertEqual(methods["DELETE"]["classification"], "POTENTIALLY RISKY")
        self.assertTrue(
            all(item["active_outcome"] == "NOT SENT" for item in methods.values())
        )
        self.assertIn("Custom method analysis", stdout)

    def test_double_opt_in_sends_unknown_but_blocks_state_changing(self) -> None:
        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 204, {"Allow": "GET, OPTIONS, BREW"}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "active-methods.json"
            code, _stdout, stderr = run_main(
                [
                    server.url,
                    "--custom-methods",
                    "GET,DELETE,BREW",
                    "--verify-custom-methods",
                    "--allow-unknown-method-verification",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--no-color",
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            [item["method"] for item in server.requests],
            ["OPTIONS", "GET", "BREW"],
        )
        methods = {
            item["method"]: item for item in report["targets"][0]["custom_methods"]
        }
        self.assertEqual(methods["DELETE"]["active_outcome"], "BLOCKED")
        self.assertEqual(methods["GET"]["active_outcome"], "RESPONSE")
        self.assertEqual(methods["BREW"]["active_outcome"], "RESPONSE")
        self.assertTrue(all(item["body"] == b"" for item in server.requests))

    def test_fingerprint_observations_and_html_dashboard(self) -> None:
        state = {"count": 0}

        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            state["count"] += 1
            return (
                204,
                {
                    "Allow": "GET, OPTIONS",
                    "Via": "1.1 edge.example",
                    "CF-Ray": f"test-ray-{state['count']}",
                    "Server": "cloudflare",
                },
                b"",
            )

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "fingerprint.json"
            csv_path = Path(tmp) / "fingerprint.csv"
            html_path = Path(tmp) / "fingerprint.html"
            code, stdout, stderr = run_main(
                [
                    server.url,
                    "--repeat",
                    "2",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--csv",
                    str(csv_path),
                    "--html",
                    str(html_path),
                    "--no-color",
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
            csv_text = csv_path.read_text(encoding="utf-8")
            html = html_path.read_text(encoding="utf-8")

        self.assertEqual(code, 0, stderr)
        fingerprint = report["targets"][0]["fingerprint"]
        indicators = [item["indicator"] for item in fingerprint["observations"]]
        self.assertIn("Via", indicators)
        self.assertIn("CF-Ray", indicators)
        self.assertIn("CF-Ray", fingerprint["varying_fields"])
        self.assertIn("declared_body_size", report["targets"][0]["requests"][0])
        self.assertIn("network_scope", report["methodology"])
        self.assertTrue(report["limitations"])
        self.assertIn("OBSERVATION", stdout)
        self.assertIn("Methodology, interpretation, and limitations", stdout)
        self.assertIn("methodology", csv_text)
        self.assertIn("limitation", csv_text)
        self.assertIn("Summary dashboard", html)
        self.assertIn("Response fingerprint observations", html)
        self.assertIn("Methodology", html)
        self.assertIn("Limitations", html)


class RetryAndHistoryTests(unittest.TestCase):
    def test_429_retry_respects_limit_and_records_retry(self) -> None:
        state = {"count": 0}

        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            state["count"] += 1
            if state["count"] == 1:
                return 429, {"Retry-After": "0", "X-Cache": "RATE-LIMIT"}, b"wait"
            return 204, {"Allow": "GET, OPTIONS", "X-Cache": "MISS"}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "retry.json"
            code, _stdout, stderr = run_main(
                [
                    server.url,
                    "--retries",
                    "1",
                    "--retry-backoff",
                    "0",
                    "--rate-limit",
                    "0",
                    "--json",
                    str(report_path),
                    "--no-color",
                ]
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))

        self.assertEqual(code, 0, stderr)
        self.assertEqual(len(server.requests), 2)
        record = report["targets"][0]["requests"][0]
        self.assertEqual(record["retries_used"], 1)
        self.assertEqual(record["retry_statuses"], [429])
        self.assertEqual(record["retry_delays"], [0.0])
        self.assertEqual(record["status_code"], 204)
        self.assertEqual(report["summary"]["retry_count"], 1)

    def test_scan_cooperatively_cancels_and_carries_completed_results(self) -> None:
        class DeterministicScanner:
            def __init__(self) -> None:
                self.cancelled = threading.Event()

            def scan_target(self, target: str) -> TargetScanResult:
                if target.endswith("/completed"):
                    return TargetScanResult(
                        target=target,
                        started_at="2026-11-29T00:00:00+00:00",
                        completed_at="2026-11-29T00:00:01+00:00",
                    )
                self.cancelled.wait(timeout=2)
                raise ScanCancelled("cancelled by deterministic test")

            def cancel(self) -> None:
                self.cancelled.set()

        def interrupt_after_first(futures):
            future_list = list(futures)
            future_list[0].result(timeout=2)
            yield future_list[0]
            raise KeyboardInterrupt

        scanner = DeterministicScanner()
        with patch(
            "httpmethodanalyzer.scanner.as_completed",
            interrupt_after_first,
        ), self.assertRaises(ScanInterrupted) as interrupted:
            scan_targets(
                [
                    "https://completed.example.test/completed",
                    "https://pending.example.test/pending",
                ],
                scanner,  # type: ignore[arg-type]
                concurrency=2,
            )

        completed_results = interrupted.exception.completed_results
        self.assertEqual(len(completed_results), 1)
        self.assertEqual(
            completed_results[0].target,
            "https://completed.example.test/completed",
        )
        self.assertTrue(scanner.cancelled.is_set())

    def test_interruption_preserves_completed_report_and_history(self) -> None:
        target = "https://completed.example.test/resource"
        response = HTTPResult(
            method="OPTIONS",
            requested_url=target,
            final_url=target,
            status_code=204,
            reason="No Content",
            headers={"Allow": "GET, OPTIONS"},
        )
        completed = TargetScanResult(
            target=target,
            started_at="2026-11-29T00:00:00+00:00",
            completed_at="2026-11-29T00:00:01+00:00",
            options_response=response,
            options_attempts=[response],
        )

        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "interrupted.json"
            database = Path(tmp) / "history.sqlite3"
            with patch(
                "httpmethodanalyzer.cli.scan_targets",
                side_effect=ScanInterrupted([completed]),
            ):
                code, _stdout, stderr = run_main(
                    [
                        target,
                        "--json",
                        str(report_path),
                        "--history-db",
                        str(database),
                        "--no-color",
                    ]
                )
            report = json.loads(report_path.read_text(encoding="utf-8"))
            history = read_history(database)

        self.assertEqual(code, 130)
        self.assertIn("Scan interrupted; preserving 1 completed target result", stderr)
        self.assertEqual(report["targets"][0]["target"], target)
        self.assertEqual(report["targets"][0]["options"]["status_code"], 204)
        self.assertEqual(history[0]["target"], target)
        self.assertEqual(history[0]["status_code"], 204)

    def test_sqlite_history_trends_export_redaction_and_delete(self) -> None:
        token = "history-secret-token"
        state = {"version": 1}

        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            if state["version"] == 1:
                return (
                    204,
                    {"Allow": "GET, OPTIONS", "X-Old": "yes", "Server": token},
                    b"",
                )
            return (
                200,
                {
                    "Allow": "GET, OPTIONS, PROPFIND",
                    "X-New": "yes",
                    "Server": token,
                },
                b"",
            )

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "history.sqlite3"
            export = Path(tmp) / "history.json"
            csv_export = Path(tmp) / "history.csv"
            common = [
                server.url,
                "--history-db",
                str(database),
                "--token",
                token,
                "--rate-limit",
                "0",
                "--no-color",
            ]
            first_code, first_out, first_err = run_main(common)
            state["version"] = 2
            second_code, second_out, second_err = run_main(common)
            records = read_history(database)
            trends = history_trends(records)
            export_code, export_out, export_err = run_main(
                [
                    "--history-db",
                    str(database),
                    "--history-export",
                    str(export),
                    "--no-color",
                ]
            )
            export_text = export.read_text(encoding="utf-8")
            csv_code, csv_out, csv_err = run_main(
                [
                    "--history-db",
                    str(database),
                    "--history-export",
                    str(csv_export),
                    "--no-color",
                ]
            )
            csv_export_text = csv_export.read_text(encoding="utf-8")
            show_code, show_out, show_err = run_main(
                [
                    "--history-db",
                    str(database),
                    "--history-show",
                    "--no-color",
                ]
            )
            delete_code, _delete_out, delete_err = run_main(
                [
                    "--history-db",
                    str(database),
                    "--history-delete",
                    "all",
                    "--no-color",
                ]
            )
            database_text = database.read_bytes().decode("latin-1", errors="ignore")
            remaining_records = read_history(database)

        self.assertEqual(first_code, 0, first_err)
        self.assertEqual(second_code, 0, second_err)
        self.assertEqual(export_code, 0, export_err)
        self.assertEqual(csv_code, 0, csv_err)
        self.assertEqual(show_code, 0, show_err)
        self.assertEqual(delete_code, 0, delete_err)
        self.assertEqual(len(records), 2)
        self.assertEqual(trends[0]["methods_appeared"], ["PROPFIND"])
        self.assertIn("history_record", csv_export_text)
        self.assertIn("trend", csv_export_text)
        for output in (
            first_out,
            second_out,
            export_out,
            export_text,
            csv_out,
            csv_export_text,
            show_out,
            database_text,
        ):
            self.assertNotIn(token, output)
        self.assertEqual(remaining_records, [])


if __name__ == "__main__":
    unittest.main()
