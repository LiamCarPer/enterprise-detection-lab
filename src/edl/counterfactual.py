"""Semantic counterfactual validation for critical detection predicates."""

from __future__ import annotations

import copy
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .artifacts import discover_artifacts
from .detection import (
    DetectionCase,
    DetectionPackage,
    _load_correlation,
    _load_query,
    _score,
    _score_correlation,
    _telemetry_event_classes,
    build_search_body,
    extract_hit_ids,
)
from .errors import DetectionError, IngestError, ValidationError
from .ingest import OpenSearchClient, normalize_event
from .loader import load_json, load_mapping
from .telemetry import load_sources


@dataclass(frozen=True)
class CounterfactualResult:
    id: str
    detection_id: str
    description: str
    base_expected: str
    base_actual: str
    counterfactual_expected: str
    counterfactual_actual: str
    passed: bool
    detail: str


def _counterfactual_paths(root: Path) -> list[Path]:
    directory = root / "counterfactuals"
    return sorted(directory.glob("*.yaml")) if directory.is_dir() else []


def _detection_path(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        if meta.get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def _set_path(document: Any, path: str, value: Any) -> None:
    parts = path.split(".")
    current = document
    for part in parts[:-1]:
        if isinstance(current, list):
            current = current[int(part)]
        elif isinstance(current, dict):
            current = current[part]
        else:
            raise DetectionError(f"Cannot traverse override path: {path}")
    final = parts[-1]
    if isinstance(current, list):
        current[int(final)] = value
    elif isinstance(current, dict):
        current[final] = value
    else:
        raise DetectionError(f"Cannot set override path: {path}")


def _scenario_events(
    detection_path: Path,
    fixture: str,
    scenario: str,
    overrides: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    path = detection_path / "fixtures" / fixture
    data = load_json(path)
    if not isinstance(data, list):
        raise DetectionError(f"{path}: fixture must be an array")
    selected = [
        copy.deepcopy(item)
        for item in data
        if isinstance(item, dict) and item.get("scenario") == scenario
    ]
    if not selected:
        raise DetectionError(f"{path}: no fixture for scenario {scenario}")
    for override in overrides:
        source = str(override["source"])
        index = int(override["index"])
        matches = [item for item in selected if item.get("source") == source]
        if index >= len(matches):
            raise DetectionError(f"{path}: no {source} event at index {index}")
        _set_path(matches[index]["event"], str(override["path"]), override["value"])
    return selected


def _package(detection_path: Path, detection_id: str, sources: dict[str, Any]) -> DetectionPackage:
    meta = load_mapping(detection_path / "meta.yaml")
    query = _load_query(detection_path, meta)
    event_classes = _telemetry_event_classes(detection_path, meta)
    correlation = _load_correlation(detection_path, meta, event_classes)
    return DetectionPackage(
        detection_id=detection_id,
        title=str(meta.get("title", "")),
        path=detection_path,
        query=query,
        cases=(),
        correlation=correlation,
    )


def _fires(
    package: DetectionPackage,
    events: list[dict[str, Any]],
    sources: dict[str, Any],
    client: OpenSearchClient,
) -> tuple[bool, str]:
    cases: list[DetectionCase] = []
    for position, fixture in enumerate(events, start=1):
        source_id = str(fixture["source"])
        source = sources.get(source_id)
        if source is None:
            raise DetectionError(f"Unknown source: {source_id}")
        try:
            normalized = normalize_event(source, fixture["event"], ingest_time=datetime.now(UTC))
        except IngestError as exc:
            raise DetectionError(str(exc)) from exc
        cases.append(
            DetectionCase(
                case_id=f"cf-{position:03d}",
                kind="positive",
                source=source_id,
                event=normalized,
                scenario="counterfactual",
            )
        )
    active = client
    index = f"edl-events-counterfactual-{package.detection_id.lower()}-{uuid4().hex[:8]}"
    try:
        active.bulk(index, [(case.case_id, case.event.document) for case in cases], refresh=True)
        matched = extract_hit_ids(
            active.search(index, build_search_body(package.query, len(cases)))
        )
        if package.correlation is not None:
            scenario_cases = [case for case in cases if case.case_id in matched]
            if not scenario_cases:
                return False, "no query hits"
            result = _score_correlation(
                replace(package, cases=tuple(cases)),
                matched,
                [0.0],
            )
            return (
                result.passed,
                f"correlation; TP={result.true_positives} FN={result.false_negatives}",
            )
        result = _score(replace(package, cases=tuple(cases)), matched, [0.0])
        return (
            result.passed,
            f"single-event; TP={result.true_positives} FN={result.false_negatives}",
        )
    finally:
        active.delete_matching(index)


def run_counterfactual(
    path: Path,
    *,
    root: Path = config.ROOT,
    sources: dict[str, Any] | None = None,
    client: OpenSearchClient | None = None,
) -> CounterfactualResult:
    schema = load_json(config.SCHEMAS_DIR / "counterfactual.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    data = load_mapping(path)
    errors = sorted(
        validator.iter_errors(data), key=lambda error: tuple(str(part) for part in error.path)
    )
    if errors:
        raise ValidationError(f"{path}: {errors[0].message}")
    active_sources = sources or {source.id: source for source in load_sources(root)}
    detection_id = str(data["detection_id"])
    detection_path = _detection_path(detection_id, root)
    package = _package(detection_path, detection_id, active_sources)
    active = client or OpenSearchClient()
    try:
        base = data["base"]
        base_events = _scenario_events(
            detection_path,
            str(base["fixture"]),
            str(base["scenario"]),
            list(base.get("overrides", [])),
        )
        base_fires, base_detail = _fires(package, base_events, active_sources, active)
        counter = data["counterfactual"]
        counter_events = _scenario_events(
            detection_path,
            str(counter["fixture"]),
            str(counter["scenario"]),
            list(counter.get("overrides", [])),
        )
        counter_fires, counter_detail = _fires(package, counter_events, active_sources, active)
    finally:
        if client is None:
            active.close()
    expected_base = str(base["expected"])
    expected_counter = str(counter["expected"])
    base_actual = "fires" if base_fires else "does_not_fire"
    counter_actual = "fires" if counter_fires else "does_not_fire"
    passed = base_actual == expected_base and counter_actual == expected_counter
    detail = f"base: {base_detail}; counterfactual: {counter_detail}"
    return CounterfactualResult(
        id=str(data["id"]),
        detection_id=detection_id,
        description=str(data["description"]),
        base_expected=expected_base,
        base_actual=base_actual,
        counterfactual_expected=expected_counter,
        counterfactual_actual=counter_actual,
        passed=passed,
        detail=detail,
    )


def run_counterfactuals(
    *,
    root: Path = config.ROOT,
    client: OpenSearchClient | None = None,
) -> list[CounterfactualResult]:
    active = client or OpenSearchClient()
    sources = {source.id: source for source in load_sources(root)}
    try:
        return [
            run_counterfactual(path, root=root, sources=sources, client=active)
            for path in _counterfactual_paths(root)
        ]
    finally:
        if client is None:
            active.close()


def render_counterfactual_report(results: list[CounterfactualResult]) -> str:
    passed = sum(result.passed for result in results)
    lines = [
        "# Semantic Counterfactual Results",
        "",
        "Generated by `edl counterfactual run`. Do not edit by hand.",
        "",
        f"- Suites: {len(results)}",
        f"- Passed: {passed}",
        f"- Failed: {len(results) - passed}",
        "",
        "Each pair changes one security-relevant condition while keeping the rest of the",
        "scenario comparable. Expected outcomes are declared independently of detector output.",
        "",
        "| Suite | Detection | Base | Counterfactual | Result | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for result in results:
        lines.append(
            f"| `{result.id}` | `{result.detection_id}` | "
            f"{result.base_actual} (expected {result.base_expected}) | "
            f"{result.counterfactual_actual} (expected {result.counterfactual_expected}) | "
            f"{'passed' if result.passed else 'failed'} | {result.detail} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_counterfactual_report(
    path: Path,
    results: list[CounterfactualResult],
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_counterfactual_report(results), encoding="utf-8")
    return path
