"""Executable backend adapters and conformance checks."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb
import httpx

from . import config
from .artifacts import discover_artifacts
from .detection import load_detection_package, run_detection
from .errors import DetectionError
from .loader import load_mapping
from .telemetry import load_sources

BACKEND_DETECTIONS: tuple[str, ...] = (
    "DET-END-001",
    "DET-IDN-001",
    "DET-IDN-002",
    "DET-CLD-001",
    "DET-CLD-008",
    "DET-END-005",
    "DET-CLD-009",
)


@dataclass(frozen=True)
class ConformanceRow:
    detection_id: str
    opensearch: bool
    duckdb: bool
    kusto: bool
    detail: str


class DuckDBBackend:
    """DuckDB adapter that evaluates SQL files against normalized documents."""

    def __init__(self, database: str = ":memory:") -> None:
        self.connection = duckdb.connect(database)
        self.connection.execute("CREATE TABLE IF NOT EXISTS events (case_id VARCHAR, doc JSON)")

    def reset(self) -> None:
        self.connection.execute("DELETE FROM events")

    def bulk(self, index: str, actions: list[tuple[str, dict[str, Any]]], *, refresh: bool) -> None:
        for case_id, document in actions:
            self.connection.execute(
                "INSERT INTO events VALUES (?, ?)",
                [case_id, json.dumps(document, sort_keys=True)],
            )

    def query(self, sql: str) -> set[str]:
        rows = self.connection.execute(sql).fetchall()
        return {str(row[0]) for row in rows}

    def close(self) -> None:
        self.connection.close()


class KustoBackend:
    """Kusto emulator adapter using the query and management REST endpoints."""

    def __init__(self, url: str | None = None, database: str | None = None) -> None:
        self.url = (url or config.KUSTO_URL).rstrip("/")
        self.database = database or config.KUSTO_DB
        self.client = httpx.Client(timeout=30.0)
        self._mgmt(".create-merge table Events (case_id:string, doc:dynamic)")

    def _post(self, path: str, csl: str) -> dict[str, Any]:
        response = self.client.post(
            f"{self.url}{path}",
            json={"db": self.database, "csl": csl},
        )
        if response.status_code >= 300:
            raise DetectionError(
                f"Kusto {path} failed with HTTP {response.status_code}: {response.text[:300]}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise DetectionError("Kusto returned a non-JSON response") from exc
        if not isinstance(payload, dict):
            raise DetectionError("Kusto returned a non-object response")
        if payload.get("error"):
            raise DetectionError(f"Kusto error: {payload['error']}")
        return payload

    def _mgmt(self, csl: str) -> dict[str, Any]:
        return self._post("/v1/rest/mgmt", csl)

    def reset(self) -> None:
        self._mgmt(".clear table Events data")

    def bulk(self, index: str, actions: list[tuple[str, dict[str, Any]]], *, refresh: bool) -> None:
        if not actions:
            return
        rows: list[str] = []
        for case_id, document in actions:
            encoded = json.dumps(document, sort_keys=True, separators=(",", ":"))
            rows.append(f'"{case_id}", dynamic({encoded})')
        for start in range(0, len(rows), 100):
            chunk = rows[start : start + 100]
            csl = (
                ".set-or-append Events <| datatable(case_id:string, doc:dynamic) ["
                + ", ".join(chunk)
                + "]"
            )
            self._mgmt(csl)

    def query(self, kql: str) -> set[str]:
        payload = self._post("/v1/rest/query", kql)
        tables = payload.get("Tables")
        if not isinstance(tables, list) or not tables:
            return set()
        first = tables[0]
        if not isinstance(first, dict):
            return set()
        rows = first.get("Rows")
        if not isinstance(rows, list):
            return set()
        matched: set[str] = set()
        for row in rows:
            if isinstance(row, list) and row:
                matched.add(str(row[0]))
        return matched

    def close(self) -> None:
        self.client.close()


def _package_path(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        if meta.get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def _backend_query(path: Path, filename: str) -> str | None:
    target = path / "queries" / filename
    if not target.is_file():
        return None
    return target.read_text(encoding="utf-8")


def _expected_cases(path: Path, sources: Any) -> set[str]:
    package = load_detection_package(path, sources)
    return {case.case_id for case in package.cases if case.kind == "positive"}


def run_conformance(root: Path = config.ROOT) -> tuple[list[ConformanceRow], list[dict[str, Any]]]:
    """Execute supported detections on OpenSearch, DuckDB, and Kusto."""
    sources = {source.id: source for source in load_sources(root)}
    rows: list[ConformanceRow] = []
    matrix: list[dict[str, Any]] = []
    for ref in discover_artifacts(root):
        if ref.kind != "detection" or "_template" in ref.path.parts:
            continue
        meta = load_mapping(ref.meta_path)
        detection_id = str(meta.get("id", ""))
        duck_sql = _backend_query(ref.path, "duckdb.sql")
        kusto_kql = _backend_query(ref.path, "kusto.kql")
        matrix.append(
            {
                "detection_id": detection_id,
                "domain": str(meta.get("domain", "")),
                "opensearch": True,
                "duckdb": duck_sql is not None,
                "kusto": kusto_kql is not None,
            }
        )
        if detection_id not in BACKEND_DETECTIONS or not duck_sql or not kusto_kql:
            continue
        package = load_detection_package(ref.path, sources)
        expected = {case.case_id for case in package.cases if case.kind == "positive"}
        open_result = run_detection(ref.path, root=root, sources=sources, latency_runs=1)
        open_matched = set(open_result.matched_ids)

        duck = DuckDBBackend()
        duck.reset()
        duck.bulk(
            "events", [(case.case_id, case.event.document) for case in package.cases], refresh=True
        )
        duck_matched = duck.query(duck_sql)
        duck.close()

        kusto = KustoBackend()
        kusto.reset()
        kusto.bulk(
            "events", [(case.case_id, case.event.document) for case in package.cases], refresh=True
        )
        kusto_matched = kusto.query(kusto_kql)
        kusto.close()

        detail = (
            f"opensearch={len(open_matched)} duckdb={len(duck_matched)} "
            f"kusto={len(kusto_matched)} expected={len(expected)}"
        )
        rows.append(
            ConformanceRow(
                detection_id,
                open_result.passed,
                duck_matched == expected,
                kusto_matched == expected,
                detail,
            )
        )
    return rows, matrix


def render_conformance(rows: list[ConformanceRow], matrix: list[dict[str, Any]]) -> str:
    lines = [
        "# Backend Conformance",
        "",
        "Generated by `edl backend conformance`. Do not edit by hand.",
        "",
        "## Executed conformance",
        "",
        "| Detection | OpenSearch | DuckDB | Kusto | Detail |",
        "|---|---|---|---|---|",
    ]
    for row in sorted(rows, key=lambda item: item.detection_id):
        lines.append(
            f"| `{row.detection_id}` | {row.opensearch} | {row.duckdb} | "
            f"{row.kusto} | {row.detail} |"
        )
    lines.extend(
        [
            "",
            "## Capability matrix",
            "",
            "| Detection | Domain | OpenSearch | DuckDB | Kusto |",
            "|---|---|---|---|---|",
        ]
    )
    for item in sorted(matrix, key=lambda row: row["detection_id"]):
        lines.append(
            f"| `{item['detection_id']}` | {item['domain']} | {item['opensearch']} | "
            f"{item['duckdb']} | {item['kusto']} |"
        )
    lines.extend(
        [
            "",
            "## Semantic differences",
            "",
            "| Behavior | OpenSearch | DuckDB | Kusto |",
            "|---|---|---|---|",
            "| Missing field | `exists` or `term` miss | `json_extract` returns NULL | "
            "dynamic access returns null |",
            "| Case sensitivity | keyword exact, text analyzed | exact string comparison | "
            "exact string comparison |",
            "| Array matching | `terms` on keyword arrays | `json_extract` and `LIKE` | "
            "`in` or `has_any` |",
            "| Full-text contains | `match_phrase` | `LIKE` | `contains` |",
            "| Correlation | runner evaluates scenarios | query returns candidates only | "
            "query returns candidates only |",
            "",
            "The conformance suite executes event-level detections. Correlation detections are",
            "evaluated by the Python runner after the native query on OpenSearch; backend",
            "queries for correlated detections return candidate events and are marked not",
            "implemented in the matrix.",
            "",
        ]
    )
    return "\n".join(lines)


def write_conformance(path: Path, rows: list[ConformanceRow], matrix: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_conformance(rows, matrix), encoding="utf-8")
    return path
