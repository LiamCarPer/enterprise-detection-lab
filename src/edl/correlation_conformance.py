"""Native correlated-backend conformance and semantic differential checks."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import duckdb

from . import config
from .artifacts import discover_artifacts
from .detection import (
    DetectionCase,
    _correlation_hit,
    build_search_body,
    extract_hit_ids,
    load_detection_package,
)
from .errors import DetectionError
from .ingest import OpenSearchClient
from .loader import load_mapping
from .telemetry import load_sources

CORRELATION_DETECTION = "DET-IDN-009"

DUCKDB_CORRELATION_SQL = """
WITH normalized AS (
    SELECT
        scenario,
        json_extract_string(doc, '$.source') AS source,
        json_extract_string(doc, '$.event_class') AS event_class,
        json_extract_string(doc, '$.action') AS action,
        json_extract_string(doc, '$.result') AS result,
        json_extract_string(doc, '$.approved_app') AS approved_app,
        json_extract_string(doc, '$.sensitive_scope') AS sensitive_scope,
        json_extract_string(doc, '$.offline_access') AS offline_access,
        json_extract_string(doc, '$.scope_categories') AS scope_categories,
        json_extract_string(doc, '$.app_access') AS app_access,
        COALESCE(json_extract_string(doc, '$.tenant_id'), 'lab-default') AS tenant_id,
        json_extract_string(doc, '$.app_identity') AS app_identity,
        CAST(
            replace(substr(json_extract_string(doc, '$.event_time'), 1, 19), 'T', ' ')
            AS TIMESTAMP
        ) AS event_time
    FROM events
),
first_step AS (
    SELECT * FROM normalized
    WHERE source = 'entra-audit'
      AND event_class = 'audit'
      AND action IN (
          'Consent to application',
          'Add OAuth2PermissionGrant',
          'Add delegated permission grant'
      )
      AND result = 'success'
      AND approved_app = 'false'
      AND sensitive_scope = 'true'
      AND offline_access = 'true'
      AND scope_categories LIKE '%mail%'
      AND app_identity IS NOT NULL
),
second_step AS (
    SELECT * FROM normalized
    WHERE source = 'm365-audit'
      AND event_class = 'mail_access'
      AND action = 'MailItemsAccessed'
      AND result = 'success'
      AND app_access = 'true'
      AND app_identity IS NOT NULL
)
SELECT DISTINCT first_step.scenario
FROM first_step
JOIN second_step
  ON first_step.tenant_id = second_step.tenant_id
 AND first_step.app_identity = second_step.app_identity
 AND first_step.scenario = second_step.scenario
WHERE date_diff('second', first_step.event_time, second_step.event_time) BETWEEN 0 AND 3600
ORDER BY first_step.scenario
"""


@dataclass(frozen=True)
class CorrelationConformanceResult:
    detection_id: str
    opensearch_scenarios: tuple[str, ...]
    duckdb_scenarios: tuple[str, ...]
    equivalent: bool
    detail: str


@dataclass(frozen=True)
class DifferentialCase:
    name: str
    description: str
    expected: bool
    opensearch: bool
    duckdb: bool
    equivalent: bool


def _package_path(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        if load_mapping(ref.meta_path).get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def _opensearch_scenarios(
    cases: tuple[DetectionCase, ...],
    query: dict[str, Any],
    correlation: Any,
    client: OpenSearchClient,
) -> set[str]:
    index = f"edl-events-correlation-conformance-{uuid4().hex[:8]}"
    try:
        client.bulk(index, [(case.case_id, case.event.document) for case in cases], refresh=True)
        matched = extract_hit_ids(client.search(index, build_search_body(query, len(cases))))
    finally:
        client.delete_matching(index)
    matched_cases = [case for case in cases if case.case_id in matched]
    scenarios: dict[str, list[DetectionCase]] = {}
    for case in matched_cases:
        scenarios.setdefault(case.scenario, []).append(case)
    return {
        scenario
        for scenario, scenario_cases in scenarios.items()
        if _correlation_hit(scenario_cases, correlation)
    }


def _duckdb_scenarios(cases: tuple[DetectionCase, ...]) -> set[str]:
    connection = duckdb.connect(":memory:")
    try:
        connection.execute(
            "CREATE TABLE events (case_id VARCHAR, scenario VARCHAR, doc JSON)"
        )
        for case in cases:
            connection.execute(
                "INSERT INTO events VALUES (?, ?, ?)",
                [case.case_id, case.scenario, json.dumps(case.event.document, sort_keys=True)],
            )
        rows = connection.execute(DUCKDB_CORRELATION_SQL).fetchall()
        return {str(row[0]) for row in rows}
    finally:
        connection.close()


def run_correlation_conformance(
    root: Path = config.ROOT,
) -> tuple[CorrelationConformanceResult, list[DifferentialCase]]:
    sources = {source.id: source for source in load_sources(root)}
    path = _package_path(CORRELATION_DETECTION, root)
    package = load_detection_package(path, sources)
    assert package.correlation is not None
    client = OpenSearchClient()
    try:
        open_scenarios = _opensearch_scenarios(
            package.cases, package.query, package.correlation, client
        )
    finally:
        client.close()
    duck_scenarios = _duckdb_scenarios(package.cases)
    result = CorrelationConformanceResult(
        detection_id=CORRELATION_DETECTION,
        opensearch_scenarios=tuple(sorted(open_scenarios)),
        duckdb_scenarios=tuple(sorted(duck_scenarios)),
        equivalent=open_scenarios == duck_scenarios,
        detail=f"opensearch={len(open_scenarios)} duckdb={len(duck_scenarios)}",
    )
    positive = [
        case
        for case in package.cases
        if case.kind == "positive" and case.scenario == "pos-1"
    ]
    differential: list[DifferentialCase] = []
    if len(positive) == 2:
        first, second = positive
        definitions = [
            ("null_app", "Null application identity must not join", False, "null"),
            ("missing_app", "Missing application identity must not join", False, "missing"),
            ("cross_tenant", "Same application name across tenants must not join", False, "tenant"),
            ("boundary_inside", "Exactly at the 3600 second boundary must join", True, "inside"),
            ("boundary_outside", "3601 seconds must not join", False, "outside"),
            ("case_mismatch", "Application identity comparison is case-sensitive", False, "case"),
        ]
        for name, description, expected, mode in definitions:
            modified_first = copy.deepcopy(first.event.document)
            modified_second = copy.deepcopy(second.event.document)
            event_time = second.event.event_time
            if mode == "null":
                modified_second["app_identity"] = None
            elif mode == "missing":
                modified_second.pop("app_identity", None)
            elif mode == "tenant":
                modified_first["tenant_id"] = "tenant-a"
                modified_second["tenant_id"] = "tenant-other"
            elif mode == "inside":
                event_time = first.event.event_time + timedelta(seconds=3600)
                modified_second["event_time"] = event_time.isoformat().replace("+00:00", "Z")
            elif mode == "outside":
                event_time = first.event.event_time + timedelta(seconds=3601)
                modified_second["event_time"] = event_time.isoformat().replace("+00:00", "Z")
            elif mode == "case":
                modified_second["app_identity"] = str(
                    modified_second.get("app_identity", "")
                ).upper()
            scenario = f"differential-{name}"
            first_event = replace(first.event, document=modified_first)
            first_case = replace(
                first,
                case_id=f"{scenario}-1",
                scenario=scenario,
                event=first_event,
            )
            second_event = replace(
                second.event,
                event_time=event_time,
                document=modified_second,
            )
            second_case = replace(
                second,
                case_id=f"{scenario}-2",
                scenario=scenario,
                event=second_event,
            )
            cases = (first_case, second_case)
            client = OpenSearchClient()
            try:
                open_match = bool(
                    _opensearch_scenarios(cases, package.query, package.correlation, client)
                )
            finally:
                client.close()
            duck_match = bool(_duckdb_scenarios(cases))
            differential.append(
                DifferentialCase(
                    name=name,
                    description=description,
                    expected=expected,
                    opensearch=open_match,
                    duckdb=duck_match,
                    equivalent=open_match == duck_match == expected,
                )
            )
    return result, differential


def render_correlation_conformance(
    result: CorrelationConformanceResult,
    differential: list[DifferentialCase],
) -> str:
    lines = [
        "# Native Correlation Conformance",
        "",
        "Generated by `edl backend correlation`. Do not edit by hand.",
        "",
        f"- Detection: `{result.detection_id}`",
        f"- OpenSearch correlation scenarios: {', '.join(result.opensearch_scenarios) or 'none'}",
        f"- DuckDB native SQL scenarios: {', '.join(result.duckdb_scenarios) or 'none'}",
        f"- Equivalent findings: {'yes' if result.equivalent else 'no'}",
        "",
        "OpenSearch executes the native query and applies the existing Python correlation",
        "runner to query hits. DuckDB evaluates the temporal join natively in SQL. The two",
        "execution boundaries are distinct and documented; this is not shared Python",
        "evaluation behind two adapters.",
        "",
        "## Semantic differential cases",
        "",
        "| Case | Description | Expected | OpenSearch | DuckDB | Consistent |",
        "|---|---|---|---|---|---|",
    ]
    for case in differential:
        lines.append(
            f"| `{case.name}` | {case.description} | {case.expected} | "
            f"{case.opensearch} | {case.duckdb} | {'yes' if case.equivalent else 'no'} |"
        )
    lines.extend(
        [
            "",
            "## Supported semantics",
            "",
            "- tenant scope",
            "- application identity exact matching",
            "- temporal ordering and the inclusive 3600 second window",
            "- null and missing join keys",
            "- case-sensitive keyword comparison",
            "",
            "## Unsupported or differing semantics",
            "",
            "- DuckDB uses UTC-normalized timestamp strings in this corpus.",
            "- OpenSearch uses keyword analysis for exact identity fields.",
            "- Full-text and array containment differences remain documented in the main",
            "  backend conformance report.",
            "",
        ]
    )
    return "\n".join(lines)


def write_correlation_conformance(
    path: Path,
    root: Path = config.ROOT,
) -> Path:
    result, differential = run_correlation_conformance(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_correlation_conformance(result, differential), encoding="utf-8")
    return path
