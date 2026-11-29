"""Baseline save/compare tests using a mutable local server."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from httpmethodanalyzer.models import TargetScanResult
from httpmethodanalyzer.reporting import compare_baseline

from .helpers import LocalHTTPServer, ResponseSpec, run_main


class BaselineIntegrationTests(unittest.TestCase):
    def test_baseline_highlights_method_header_and_status_changes(self) -> None:
        state = {"version": 1}

        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            if state["version"] == 1:
                return (
                    204,
                    {
                        "Allow": "GET, OPTIONS, DELETE",
                        "Access-Control-Allow-Methods": "GET, DELETE",
                        "X-Old-Header": "present",
                    },
                    b"",
                )
            return (
                200,
                {
                    "Allow": "GET, OPTIONS, PUT",
                    "Access-Control-Allow-Methods": "GET, PUT, TRACE",
                    "X-New-Header": "present",
                },
                b"",
            )

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            baseline_path = Path(tmp) / "baseline.json"
            report_path = Path(tmp) / "comparison.json"
            first_code, first_out, first_err = run_main(
                [
                    server.url,
                    "--save-baseline",
                    str(baseline_path),
                    "--rate-limit",
                    "0",
                    "--no-color",
                ]
            )
            self.assertEqual(first_code, 0, first_err)
            self.assertTrue(baseline_path.exists())
            self.assertIn("Baseline written", first_out)

            state["version"] = 2
            second_code, second_out, second_err = run_main(
                [
                    server.url,
                    "--compare-baseline",
                    str(baseline_path),
                    "--json",
                    str(report_path),
                    "--rate-limit",
                    "0",
                    "--no-color",
                ]
            )

            self.assertEqual(second_code, 0, second_err)
            report = json.loads(report_path.read_text(encoding="utf-8"))

        difference = report["baseline_comparison"][0]
        self.assertTrue(difference["changed"])
        self.assertEqual(difference["status_before"], 204)
        self.assertEqual(difference["status_after"], 200)
        self.assertEqual(difference["methods_appeared"], ["PUT", "TRACE"])
        self.assertEqual(difference["methods_disappeared"], ["DELETE"])
        self.assertIn("X-New-Header", difference["headers_appeared"])
        self.assertIn("X-Old-Header", difference["headers_disappeared"])
        self.assertEqual(difference["allow_methods_appeared"], ["PUT"])
        self.assertEqual(difference["allow_methods_disappeared"], ["DELETE"])
        self.assertEqual(difference["cors_methods_appeared"], ["PUT", "TRACE"])
        self.assertEqual(difference["cors_methods_disappeared"], ["DELETE"])
        self.assertIn("Methods appeared: PUT, TRACE", second_out)
        self.assertIn("Response headers disappeared: X-Old-Header", second_out)

    def test_failed_current_scan_does_not_infer_disappearance(self) -> None:
        baseline = {
            "targets": [
                {
                    "target": "https://example.com/",
                    "scan_succeeded": True,
                    "status_code": 204,
                    "advertised_methods": ["GET", "OPTIONS", "PUT"],
                    "advertised_by_header": {
                        "Allow": ["GET", "OPTIONS", "PUT"],
                        "Access-Control-Allow-Methods": [],
                    },
                    "response_header_names": ["Allow", "Server"],
                }
            ]
        }
        failed = TargetScanResult(
            target="https://example.com/",
            started_at="2026-01-01T00:00:00+00:00",
            completed_at="2026-01-01T00:00:01+00:00",
            error="connection failed",
        )
        difference = compare_baseline(baseline, [failed], [])[0]
        self.assertEqual(difference.methods_disappeared, [])
        self.assertEqual(difference.headers_disappeared, [])
        self.assertIn("not inferred", difference.comparison_note)
        self.assertTrue(difference.changed)

    def test_fail_on_change_exit_code(self) -> None:
        state = {"allow": "GET, OPTIONS"}

        def responder(
            _method: str, _path: str, _headers: dict[str, str], _body: bytes
        ) -> ResponseSpec:
            return 204, {"Allow": state["allow"]}, b""

        with LocalHTTPServer(responder) as server, tempfile.TemporaryDirectory() as tmp:
            baseline_path = Path(tmp) / "baseline.json"
            first_code, _, _ = run_main(
                [
                    server.url,
                    "--save-baseline",
                    str(baseline_path),
                    "--rate-limit",
                    "0",
                    "--no-color",
                ]
            )
            self.assertEqual(first_code, 0)
            state["allow"] = "GET, OPTIONS, PUT"
            changed_code, _, changed_err = run_main(
                [
                    server.url,
                    "--compare-baseline",
                    str(baseline_path),
                    "--fail-on-change",
                    "--rate-limit",
                    "0",
                    "--no-color",
                ]
            )
        self.assertEqual(changed_code, 5, changed_err)


if __name__ == "__main__":
    unittest.main()
