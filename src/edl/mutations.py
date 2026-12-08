"""Deterministic mutation suite for detection robustness."""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import config
from .artifacts import discover_artifacts
from .detection import (
    FIXTURE_KINDS,
    DetectionCase,
    DetectionPackage,
    _score,
    _score_correlation,
    build_search_body,
    extract_hit_ids,
)
from .errors import DetectionError, IngestError
from .ingest import OpenSearchClient, normalize_event
from .loader import load_json, load_mapping
from .telemetry import TelemetrySource, load_sources

MUTATION_CLASSES = {
    "field_order": "input_format",
    "timestamp_format": "input_format",
    "nulls": "input_format",
    "unicode": "input_format",
    "nested_flat": "input_format",
    "case": "input_format",
    "duplicate": "input_format",
    "out_of_order": "input_format",
}


@dataclass(frozen=True)
class MutationResult:
    detection_id: str
    mutation: str
    applicable: bool
    passed: bool
    detail: str

    @property
    def mutation_class(self) -> str:
        return MUTATION_CLASSES.get(self.mutation, "unknown")

    @property
    def status(self) -> str:
        if not self.applicable:
            return "not_applicable"
        return "passed" if self.passed else "failed"

    @property
    def executed(self) -> bool:
        return self.applicable


def _shift_timestamps(value: Any) -> Any:
    if isinstance(value, str) and "T" in value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.astimezone(UTC).isoformat().replace("+00:00", "+00:00")
        except ValueError:
            return value
    if isinstance(value, dict):
        return {key: _shift_timestamps(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_shift_timestamps(item) for item in value]
    return value


def _reverse_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _reverse_keys(item) for key, item in reversed(list(value.items()))}
    if isinstance(value, list):
        return [_reverse_keys(item) for item in value]
    return value


def _add_nulls(value: Any) -> Any:
    if isinstance(value, dict):
        result = {key: _add_nulls(item) for key, item in value.items()}
        result["mutation_null"] = None
        return result
    if isinstance(value, list):
        return [_add_nulls(item) for item in value]
    return value


def _add_unicode(value: Any) -> Any:
    if isinstance(value, dict):
        result = {key: _add_unicode(item) for key, item in value.items()}
        result["mutation_unicode"] = "caf\u00e9 \u2603 \u4f60\u597d"
        return result
    if isinstance(value, list):
        return [_add_unicode(item) for item in value]
    return value


def _add_nested(value: Any) -> Any:
    if isinstance(value, dict):
        result = {key: _add_nested(item) for key, item in value.items()}
        result["mutation_nested"] = {"level": {"value": 1}}
        return result
    if isinstance(value, list):
        return [_add_nested(item) for item in value]
    return value


def _uppercase_notes(value: Any) -> Any:
    if isinstance(value, dict):
        result = {key: _uppercase_notes(item) for key, item in value.items()}
        if "note" in result and isinstance(result["note"], str):
            result["note"] = result["note"].upper()
        return result
    if isinstance(value, list):
        return [_uppercase_notes(item) for item in value]
    return value


MUTATIONS: dict[str, Callable[[Any], Any]] = {
    "field_order": _reverse_keys,
    "timestamp_format": _shift_timestamps,
    "nulls": _add_nulls,
    "unicode": _add_unicode,
    "nested_flat": _add_nested,
    "case": _uppercase_notes,
    "duplicate": copy.deepcopy,
    "out_of_order": copy.deepcopy,
}


def _package_path(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        if meta.get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def _mutated_cases(
    path: Path,
    sources: dict[str, TelemetrySource],
    mutation: str,
) -> tuple[tuple[DetectionCase, ...], bool]:
    applied = False
    cases: list[DetectionCase] = []
    for kind in FIXTURE_KINDS:
        fixture_path = path / "fixtures" / f"{kind}.json"
        fixtures = load_json(fixture_path)
        if not isinstance(fixtures, list):
            raise DetectionError(f"{fixture_path}: fixture must be an array")
        items = list(fixtures)
        if mutation == "duplicate":
            items = items + items[:1]
            applied = True
        if mutation == "out_of_order":
            items = list(reversed(items))
            applied = True
        for position, fixture in enumerate(items, start=1):
            source_id = str(fixture["source"])
            source = sources.get(source_id)
            if source is None:
                raise DetectionError(f"Unknown source: {source_id}")
            raw = copy.deepcopy(fixture["event"])
            if mutation not in {"duplicate", "out_of_order"}:
                raw = MUTATIONS[mutation](raw)
                applied = True
            try:
                normalized = normalize_event(source, raw, ingest_time=datetime.now(UTC))
            except IngestError as exc:
                raise DetectionError(str(exc)) from exc
            scenario = fixture.get("scenario")
            cases.append(
                DetectionCase(
                    case_id=f"{kind}-{position:03d}",
                    kind=kind,
                    source=source_id,
                    event=normalized,
                    scenario=scenario if isinstance(scenario, str) else f"{kind}-{position:03d}",
                )
            )
    return tuple(cases), applied


def run_mutation(
    detection_id: str,
    mutation: str,
    *,
    root: Path = config.ROOT,
    client: OpenSearchClient | None = None,
) -> MutationResult:
    """Run one mutation against a detection package."""
    if mutation not in MUTATIONS:
        raise DetectionError(f"Unknown mutation: {mutation}")
    path = _package_path(detection_id, root)
    sources = {source.id: source for source in load_sources(root)}
    from .detection import _load_correlation, _load_query, _telemetry_event_classes

    meta = load_mapping(path / "meta.yaml")
    query = _load_query(path, meta)
    event_classes = _telemetry_event_classes(path, meta)
    correlation = _load_correlation(path, meta, event_classes)
    cases, applicable = _mutated_cases(path, sources, mutation)
    if not applicable:
        return MutationResult(detection_id, mutation, False, False, "no applicable field")
    package = DetectionPackage(
        detection_id=detection_id,
        title=str(meta.get("title", "")),
        path=path,
        query=query,
        cases=cases,
        correlation=correlation,
    )
    active = client or OpenSearchClient()
    index = f"edl-events-mutation-{detection_id.lower()}-{uuid4().hex[:8]}"
    try:
        active.bulk(index, [(case.case_id, case.event.document) for case in cases], refresh=True)
        body = build_search_body(package.query, len(cases))
        matched = extract_hit_ids(active.search(index, body))
        result = (
            _score_correlation(package, matched, [0.0])
            if package.correlation is not None
            else _score(package, matched, [0.0])
        )
    finally:
        active.delete_matching(index)
        if client is None:
            active.close()
    return MutationResult(
        detection_id=detection_id,
        mutation=mutation,
        applicable=True,
        passed=result.passed,
        detail=f"FN={result.false_negatives} FP={result.false_positives}",
    )


def run_mutations(
    detection_id: str,
    *,
    root: Path = config.ROOT,
    client: OpenSearchClient | None = None,
) -> list[MutationResult]:
    active = client or OpenSearchClient()
    try:
        return [
            run_mutation(detection_id, mutation, root=root, client=active) for mutation in MUTATIONS
        ]
    finally:
        if client is None:
            active.close()


def render_mutation_report(results: list[MutationResult]) -> str:
    lines = [
        "# Mutation Results",
        "",
        "Generated by `edl quality mutations`. Do not edit by hand.",
        "",
        "| Detection | Mutation | Applicable | Status | Detail |",
        "|---|---|---|---|---|",
    ]
    for result in results:
        lines.append(
            f"| `{result.detection_id}` | {result.mutation} | {result.applicable} | "
            f"{'passed' if result.passed else 'failed'} | {result.detail} |"
        )
    lines.extend(
        [
            "",
            "Mutations cover field order, timestamp format, nulls, unicode, nested versus flat",
            "fields, case changes, duplicates, and out-of-order events. The suite checks that",
            "normalization and query semantics remain stable on synthetic fixtures.",
            "",
        ]
    )
    return "\n".join(lines)


def write_mutation_report(path: Path, results: list[MutationResult]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_mutation_report(results), encoding="utf-8")
    return path
