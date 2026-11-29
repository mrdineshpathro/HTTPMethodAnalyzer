"""Unit tests for parsing, classification, validation, and interpretation."""

from __future__ import annotations

import argparse
import unittest

from httpmethodanalyzer.analysis import (
    analyze_response,
    assess_method,
    collect_advertised_methods,
    parse_method_header,
    verification_interpretation,
)
from httpmethodanalyzer.cli import (
    ConfigurationError,
    concurrency_value,
    nonnegative_float,
    parse_custom_headers,
    parse_verification_methods,
    positive_float,
    validate_url,
)


class MethodAnalysisTests(unittest.TestCase):
    def test_method_header_normalization_and_sources(self) -> None:
        self.assertEqual(
            parse_method_header("GET, post, PUT, GET, *, not a method"),
            ["GET", "POST", "PUT"],
        )
        methods, sources = collect_advertised_methods(
            {
                "allow": "GET, PUT",
                "ACCESS-CONTROL-ALLOW-METHODS": "GET, DELETE",
            }
        )
        self.assertEqual(methods, ["GET", "PUT", "DELETE"])
        self.assertEqual(
            sources,
            {
                "GET": ["Allow", "Access-Control-Allow-Methods"],
                "PUT": ["Allow"],
                "DELETE": ["Access-Control-Allow-Methods"],
            },
        )

    def test_method_categories_and_groups(self) -> None:
        self.assertEqual(assess_method("GET").group, "INFORMATIONAL")
        self.assertEqual(assess_method("BREW").classification, "UNUSUAL")
        self.assertEqual(assess_method("PROPFIND").classification, "WEBDAV")
        self.assertEqual(
            assess_method("DELETE").group,
            "POTENTIALLY RISKY",
        )

    def test_header_discrepancy_explains_cors_semantics(self) -> None:
        findings, notes = analyze_response(
            {
                "Allow": "GET, OPTIONS, PUT",
                "Access-Control-Allow-Methods": "GET, DELETE",
            }
        )
        self.assertEqual(
            {item.method for item in findings}, {"GET", "OPTIONS", "PUT", "DELETE"}
        )
        discrepancy = next(
            note for note in notes if note.check_id == "advertisement-discrepancy"
        )
        self.assertEqual(discrepancy.group, "REVIEW RECOMMENDED")
        semantics = next(note for note in notes if note.check_id == "header-semantics")
        self.assertIn("browser", semantics.description)
        self.assertIn("non-browser", semantics.description)

    def test_missing_headers_are_not_treated_as_proof(self) -> None:
        findings, notes = analyze_response({})
        self.assertEqual(findings, [])
        missing = next(
            note for note in notes if note.check_id == "method-headers-missing"
        )
        self.assertIn("do not prove", missing.description)

    def test_verification_interpretations_remain_cautious(self) -> None:
        for method, status in (("GET", 200), ("PROPFIND", 207), ("GET", 405)):
            with self.subTest(method=method, status=status):
                text = verification_interpretation(method, status)
                self.assertIn("cannot conclusively confirm", text)


class ConfigurationTests(unittest.TestCase):
    def test_url_numeric_and_concurrency_validation(self) -> None:
        self.assertEqual(validate_url("https://example.com/a"), "https://example.com/a")
        for value in ("example.com", "https://user:secret@example.com/"):
            with self.subTest(value=value), self.assertRaises(
                argparse.ArgumentTypeError
            ):
                validate_url(value)
        self.assertEqual(positive_float("2.5"), 2.5)
        self.assertEqual(nonnegative_float("0"), 0.0)
        self.assertEqual(concurrency_value("10"), 10)
        with self.assertRaises(argparse.ArgumentTypeError):
            concurrency_value("11")

    def test_body_framing_headers_are_blocked(self) -> None:
        for header in ("Content-Length: 12", "Transfer-Encoding: chunked"):
            with self.subTest(header=header), self.assertRaises(ConfigurationError):
                parse_custom_headers([header])

    def test_verification_list_is_normalized(self) -> None:
        self.assertEqual(
            parse_verification_methods(["get,HEAD", "TRACE,get"]),
            ["GET", "HEAD", "TRACE"],
        )


if __name__ == "__main__":
    unittest.main()
