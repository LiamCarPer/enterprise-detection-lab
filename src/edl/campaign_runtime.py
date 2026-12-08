"""Campaign-instance execution against independently declared ground truth."""

from __future__ import annotations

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
    _correlation_hit,
    build_search_body,
    extract_hit_ids,
    load_detection_package,
)
from .errors import DetectionError, ValidationError
from .ingest import OpenSearchClient
from .loader import load_json, load_mapping


@dataclass(frozen=True)
class InstanceGroundTruth:
    step_id: str
    expected_detections: tuple[str, ...]
    expected_entities: dict[str, Any]
    evidence_ids: tuple[str, ...]
    expected_status: str
    observability_gap: str | None


@dataclass(frozen=True)
class CampaignInstance:
    id: str
    campaign_id: str
    name: str
    description: str
    scenario: str
    ground_truth: tuple[InstanceGroundTruth, ...]
    events: tuple[dict[str, Any], ...]
    path: Path


@dataclass(frozen=True)
class StepExecution:
    step_id: str
    expected_status: str
    actual_status: str
    expected_detections: tuple[str, ...]
    observed_detections: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class InstanceExecution:
    instance_id: str
    campaign_id: str
    scenario: str
    steps: tuple[StepExecution, ...]


def _instance_paths(root: Path) -> list[Path]:
    directory = root / "campaigns" / "instances"
    return sorted(directory.glob("*.yaml")) if directory.is_dir() else []


def load_campaign_instances(root: Path = config.ROOT) -> list[CampaignInstance]:
    schema = load_json(config.SCHEMAS_DIR / "campaign-instance.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    instances: list[CampaignInstance] = []
    for path in _instance_paths(root):
        data = load_mapping(path)
        errors = sorted(
            validator.iter_errors(data), key=lambda error: tuple(str(part) for part in error.path)
        )
        if errors:
            raise ValidationError(f"{path}: {errors[0].message}")
        ground_truth = tuple(
            InstanceGroundTruth(
                step_id=str(item["step_id"]),
                expected_detections=tuple(str(value) for value in item["expected_detections"]),
                expected_entities=dict(item.get("expected_entities", {})),
                evidence_ids=tuple(str(value) for value in item.get("evidence_ids", [])),
                expected_status=str(item["expected_status"]),
                observability_gap=(
                    str(item["observability_gap"]) if item.get("observability_gap") else None
                ),
            )
            for item in data["ground_truth"]
        )
        instances.append(
            CampaignInstance(
                id=str(data["id"]),
                campaign_id=str(data["campaign_id"]),
                name=str(data["name"]),
                description=str(data["description"]),
                scenario=str(data["scenario"]),
                ground_truth=ground_truth,
                events=tuple(data["events"]),
                path=path,
            )
        )
    return instances


def _detection_path(detection_id: str, root: Path) -> Path:
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        if meta.get("id") == detection_id:
            return ref.path
    raise DetectionError(f"Detection not found: {detection_id}")


def _instance_cases(
    instance: CampaignInstance,
    root: Path,
    sources: dict[str, Any],
) -> tuple[tuple[DetectionCase, ...], set[str]]:
    cases: list[DetectionCase] = []
    loaded_detections: set[str] = set()
    ingest_time = datetime.now(UTC)
    for event_ref in instance.events:
        detection_id = str(event_ref["detection_id"])
        fixture = root / str(event_ref["fixture"])
        if not fixture.is_file():
            raise DetectionError(f"{instance.id}: fixture missing: {fixture}")
        kind = str(event_ref.get("kind", "positive"))
        scenario = event_ref.get("scenario")
        package = load_detection_package(
            _detection_path(detection_id, root), sources, ingest_time=ingest_time
        )
        loaded_detections.add(detection_id)
        selected = [
            case
            for case in package.cases
            if case.kind == kind and (scenario is None or case.scenario == scenario)
        ]
        for case in selected:
            cases.append(replace(case, case_id=f"{detection_id}:{case.case_id}"))
    return tuple(cases), loaded_detections


def _lookup(document: Any, dotted: str) -> Any:
    current = document
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _matches_entities(
    cases: tuple[DetectionCase, ...],
    matched_ids: set[str],
    expected: dict[str, Any],
) -> bool:
    if not expected:
        return True
    for case in cases:
        if case.case_id not in matched_ids:
            continue
        if all(_lookup(case.event.document, key) == value for key, value in expected.items()):
            return True
    return False


def evaluate_campaign_instance(
    instance: CampaignInstance,
    *,
    root: Path = config.ROOT,
    sources: dict[str, Any] | None = None,
    client: OpenSearchClient | None = None,
) -> InstanceExecution:
    from .telemetry import load_sources

    active_sources = sources or {source.id: source for source in load_sources(root)}
    cases, loaded_detections = _instance_cases(instance, root, active_sources)
    if not cases:
        raise DetectionError(f"{instance.id}: no scenario events were loaded")
    active = client or OpenSearchClient()
    index = f"edl-events-campaign-{instance.id.lower()}-{uuid4().hex[:8]}"
    steps: list[StepExecution] = []
    try:
        active.bulk(
            index,
            [(case.case_id, case.event.document) for case in cases],
            refresh=True,
        )
        for truth in instance.ground_truth:
            if not truth.expected_detections:
                steps.append(
                    StepExecution(
                        step_id=truth.step_id,
                        expected_status=truth.expected_status,
                        actual_status="unobservable",
                        expected_detections=(),
                        observed_detections=(),
                        detail=truth.observability_gap or "No expected detection is declared.",
                    )
                )
                continue
            observed: list[str] = []
            detail_parts: list[str] = []
            for detection_id in truth.expected_detections:
                if detection_id not in loaded_detections:
                    detail_parts.append(f"{detection_id}: no scenario events loaded")
                    continue
                package = load_detection_package(
                    _detection_path(detection_id, root),
                    active_sources,
                    ingest_time=datetime.now(UTC),
                )
                body = build_search_body(package.query, len(cases))
                response = active.search(index, body)
                matched = extract_hit_ids(response)
                if package.correlation is not None:
                    scenario_cases = [case for case in cases if case.case_id in matched]
                    if not _correlation_hit(scenario_cases, package.correlation):
                        detail_parts.append(f"{detection_id}: correlation not satisfied")
                        continue
                if not _matches_entities(cases, matched, truth.expected_entities):
                    detail_parts.append(f"{detection_id}: entity attribution mismatch")
                    continue
                observed.append(detection_id)
            if len(observed) == len(truth.expected_detections):
                actual = "validated"
            elif observed:
                actual = "partial"
            else:
                actual = "missed"
            steps.append(
                StepExecution(
                    step_id=truth.step_id,
                    expected_status=truth.expected_status,
                    actual_status=actual,
                    expected_detections=truth.expected_detections,
                    observed_detections=tuple(observed),
                    detail="; ".join(detail_parts) or "all expected detections fired",
                )
            )
    finally:
        active.delete_matching(index)
        if client is None:
            active.close()
    return InstanceExecution(
        instance_id=instance.id,
        campaign_id=instance.campaign_id,
        scenario=instance.scenario,
        steps=tuple(steps),
    )


def evaluate_campaign_instances(
    instances: list[CampaignInstance],
    *,
    root: Path = config.ROOT,
    client: OpenSearchClient | None = None,
) -> list[InstanceExecution]:
    active = client or OpenSearchClient()
    try:
        return [
            evaluate_campaign_instance(instance, root=root, client=active) for instance in instances
        ]
    finally:
        if client is None:
            active.close()


def render_campaign_execution_report(results: list[InstanceExecution]) -> str:
    total = sum(len(result.steps) for result in results)
    validated = sum(
        step.actual_status == "validated" for result in results for step in result.steps
    )
    partial = sum(step.actual_status == "partial" for result in results for step in result.steps)
    missed = sum(step.actual_status == "missed" for result in results for step in result.steps)
    unobservable = sum(
        step.actual_status == "unobservable" for result in results for step in result.steps
    )
    lines = [
        "# Campaign Instance Execution",
        "",
        "Generated by `edl campaign execute`. Do not edit by hand.",
        "",
        f"- Instances: {len(results)}",
        f"- Steps: {total}",
        f"- Validated: {validated}",
        f"- Partial: {partial}",
        f"- Missed: {missed}",
        f"- Unobservable: {unobservable}",
        "",
        "Expected findings are declared independently in `campaigns/instances/`. The",
        "executor runs the declared scenario events through the normal detection query and",
        "correlation path. A candidate query hit is not a completed finding, and a finding",
        "for an unrelated entity does not satisfy a step.",
        "",
        "| Instance | Step | Expected | Actual | Observed | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for result in results:
        for step in result.steps:
            lines.append(
                f"| `{result.instance_id}` | {step.step_id} | {step.expected_status} | "
                f"{step.actual_status} | {', '.join(step.observed_detections) or 'none'} | "
                f"{step.detail} |"
            )
    lines.append("")
    return "\n".join(lines)


def write_campaign_execution_report(
    path: Path,
    results: list[InstanceExecution],
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_campaign_execution_report(results), encoding="utf-8")
    return path
