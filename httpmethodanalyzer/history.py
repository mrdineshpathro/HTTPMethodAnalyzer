"""Local SQLite history storage, trend comparison, deletion, and export."""

from __future__ import annotations

import csv
import json
import logging
import sqlite3
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .analysis import collect_advertised_methods
from .models import TargetScanResult
from .security import redact_secrets, redact_url, scrub_data

logger = logging.getLogger(__name__)
SCHEMA_VERSION = 1


class HistoryError(RuntimeError):
    """Raised for local history database or export errors."""


def connect_history(path: Path) -> sqlite3.Connection:
    try:
        connection = sqlite3.connect(path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                target TEXT NOT NULL,
                succeeded INTEGER NOT NULL,
                status_code INTEGER,
                advertised_methods_json TEXT NOT NULL,
                response_header_names_json TEXT NOT NULL,
                fingerprint_json TEXT NOT NULL,
                error TEXT
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_target_time ON scans(target, scanned_at)"
        )
        connection.execute(
            "INSERT OR REPLACE INTO metadata(key, value) VALUES('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        connection.commit()
        return connection
    except sqlite3.Error as exc:
        raise HistoryError(f"history database error: {exc}") from exc


def store_results(
    path: Path, results: Sequence[TargetScanResult], secrets: Sequence[str]
) -> int:
    """Store completed, redacted target observations in one transaction."""
    if not results:
        return 0
    connection = connect_history(path)
    try:
        with connection:
            for result in results:
                response = result.options_response
                methods = (
                    sorted(collect_advertised_methods(response.headers)[0])
                    if response
                    else []
                )
                header_names = (
                    sorted(response.headers, key=str.lower) if response else []
                )
                fingerprint = asdict(result.fingerprint) if result.fingerprint else {}
                connection.execute(
                    """
                    INSERT INTO scans(
                        scanned_at, target, succeeded, status_code,
                        advertised_methods_json, response_header_names_json,
                        fingerprint_json, error
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.completed_at,
                        redact_url(result.target, secrets),
                        int(result.succeeded),
                        response.status_code if response else None,
                        json.dumps(scrub_data(methods, secrets), sort_keys=True),
                        json.dumps(scrub_data(header_names, secrets), sort_keys=True),
                        json.dumps(scrub_data(fingerprint, secrets), sort_keys=True),
                        redact_secrets(result.error, secrets) if result.error else None,
                    ),
                )
        logger.info("Stored %d completed scan result(s) in history", len(results))
        return len(results)
    except sqlite3.Error as exc:
        raise HistoryError(f"could not store scan history: {exc}") from exc
    finally:
        connection.close()


def read_history(path: Path, target: str | None = None) -> list[dict[str, Any]]:
    connection = connect_history(path)
    try:
        if target:
            rows = connection.execute(
                "SELECT * FROM scans WHERE target = ? ORDER BY scanned_at, id",
                (target,),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT * FROM scans ORDER BY target, scanned_at, id"
            ).fetchall()
    except sqlite3.Error as exc:
        raise HistoryError(f"could not read scan history: {exc}") from exc
    finally:
        connection.close()
    records: list[dict[str, Any]] = []
    for row in rows:
        records.append(
            {
                "id": row["id"],
                "scanned_at": row["scanned_at"],
                "target": row["target"],
                "succeeded": bool(row["succeeded"]),
                "status_code": row["status_code"],
                "advertised_methods": json.loads(row["advertised_methods_json"]),
                "response_header_names": json.loads(row["response_header_names_json"]),
                "fingerprint": json.loads(row["fingerprint_json"]),
                "error": row["error"],
            }
        )
    return records


def history_trends(records: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare consecutive observations for each target."""
    previous_by_target: dict[str, dict[str, Any]] = {}
    trends: list[dict[str, Any]] = []
    for record in records:
        target = str(record["target"])
        previous = previous_by_target.get(target)
        if previous:
            old_methods = set(previous.get("advertised_methods", []))
            new_methods = set(record.get("advertised_methods", []))
            old_headers = set(previous.get("response_header_names", []))
            new_headers = set(record.get("response_header_names", []))
            trend = {
                "target": target,
                "from_timestamp": previous.get("scanned_at"),
                "to_timestamp": record.get("scanned_at"),
                "status_before": previous.get("status_code"),
                "status_after": record.get("status_code"),
                "methods_appeared": sorted(new_methods - old_methods),
                "methods_disappeared": sorted(old_methods - new_methods),
                "headers_appeared": sorted(new_headers - old_headers, key=str.lower),
                "headers_disappeared": sorted(old_headers - new_headers, key=str.lower),
            }
            trend["changed"] = any(
                (
                    trend["status_before"] != trend["status_after"],
                    trend["methods_appeared"],
                    trend["methods_disappeared"],
                    trend["headers_appeared"],
                    trend["headers_disappeared"],
                )
            )
            trends.append(trend)
        previous_by_target[target] = record
    return trends


def delete_history(path: Path, mode: str, target: str | None = None) -> int:
    connection = connect_history(path)
    try:
        with connection:
            if mode == "all":
                cursor = connection.execute("DELETE FROM scans")
            elif mode == "target" and target:
                cursor = connection.execute(
                    "DELETE FROM scans WHERE target = ?", (target,)
                )
            else:
                raise HistoryError(
                    "target deletion requires --history-target with the stored target URL"
                )
        return max(cursor.rowcount, 0)
    except sqlite3.Error as exc:
        raise HistoryError(f"could not delete scan history: {exc}") from exc
    finally:
        connection.close()


def export_history(path: Path, output: Path, target: str | None = None) -> int:
    records = read_history(path, target)
    trends = history_trends(records)
    try:
        if output.suffix.lower() == ".csv":
            fieldnames = [
                "record_type",
                "id",
                "scanned_at",
                "target",
                "succeeded",
                "status_code",
                "advertised_methods",
                "response_header_names",
                "fingerprint",
                "error",
                "from_timestamp",
                "to_timestamp",
                "status_before",
                "status_after",
                "methods_appeared",
                "methods_disappeared",
                "headers_appeared",
                "headers_disappeared",
                "changed",
            ]
            with output.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                for record in records:
                    writer.writerow(
                        {
                            "record_type": "history_record",
                            "id": record.get("id", ""),
                            "scanned_at": record.get("scanned_at", ""),
                            "target": record.get("target", ""),
                            "succeeded": record.get("succeeded", ""),
                            "status_code": record.get("status_code", ""),
                            "advertised_methods": ";".join(
                                record.get("advertised_methods", [])
                            ),
                            "response_header_names": ";".join(
                                record.get("response_header_names", [])
                            ),
                            "fingerprint": json.dumps(
                                record.get("fingerprint", {}), sort_keys=True
                            ),
                            "error": record.get("error", ""),
                        }
                    )
                for trend in trends:
                    writer.writerow(
                        {
                            "record_type": "trend",
                            "target": trend.get("target", ""),
                            "from_timestamp": trend.get("from_timestamp", ""),
                            "to_timestamp": trend.get("to_timestamp", ""),
                            "status_before": trend.get("status_before", ""),
                            "status_after": trend.get("status_after", ""),
                            "methods_appeared": ";".join(
                                trend.get("methods_appeared", [])
                            ),
                            "methods_disappeared": ";".join(
                                trend.get("methods_disappeared", [])
                            ),
                            "headers_appeared": ";".join(
                                trend.get("headers_appeared", [])
                            ),
                            "headers_disappeared": ";".join(
                                trend.get("headers_disappeared", [])
                            ),
                            "changed": trend.get("changed", ""),
                        }
                    )
        else:
            output.write_text(
                json.dumps(
                    {
                        "kind": "http-method-analyzer-history-export",
                        "schema_version": SCHEMA_VERSION,
                        "records": records,
                        "trends": trends,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                encoding="utf-8",
            )
    except OSError as exc:
        raise HistoryError(f"could not export history: {exc}") from exc
    return len(records)
