"""Aggregate detection metrics into a reviewable report."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import config
from .errors import DetectionError, ValidationError
from .inventory import load_inventory
from .loader import load_json, load_mapping


@dataclass(frozen=True)
class DetectionMetrics:
    """Committed statistical evidence for one detection package."""

    detection_id: str
    title: str
    domain: str
    status: str
    lifecycle_state: str
    evaluation_unit: str
    sample_size: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    candidate_query_hits: int
    completed_findings: int
    precision: float | None
    recall: float | None
    false_positive_rate: float | None
    latency_ms_p50: float
    latency_ms_p95: float
    measured_at: str
    method: str
    limitations: tuple[str, ...]
    corpus_id: str
    corpus_sha256: str
    detector_version: str
    evaluator_version: str
    path: Path

    @property
    def positive_population(self) -> int:
        return self.true_positives + self.false_negatives

    @property
    def negative_population(self) -> int:
        return self.false_positives + self.true_negatives

    @property
    def predicted_positive_population(self) -> int:
        return self.true_positives + self.false_positives


def _number(payload: dict[str, Any], key: str, path: Path) -> float | None:
    value = payload.get(key)
    if value is None:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise DetectionError(f"{path}: metrics.{key} must be a number or null")
    return float(value)


def _integer(payload: dict[str, Any], key: str, path: Path) -> int:
    value = payload.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise DetectionError(f"{path}: {key} must be a non-negative integer")
    return value


def _load_one(path: Path, root: Path) -> DetectionMetrics:
    try:
        meta = load_mapping(path / "meta.yaml")
        payload = load_json(path / "metrics.json")
    except ValidationError as exc:
        raise DetectionError(str(exc)) from exc
    if not isinstance(payload, dict):
        raise DetectionError(f"{path}: metrics.json must be an object")

    detection_id = meta.get("id")
    title = meta.get("title")
    domain = meta.get("domain")
    status = meta.get("status")
    if not isinstance(detection_id, str) or not detection_id:
        raise DetectionError(f"{path}: meta.id is missing")
    if not isinstance(title, str) or not title:
        raise DetectionError(f"{path}: meta.title is missing")
    if not isinstance(domain, str) or not domain:
        raise DetectionError(f"{path}: meta.domain is missing")
    if not isinstance(status, str) or not status:
        raise DetectionError(f"{path}: meta.status is missing")

    evaluation = payload.get("evaluation")
    if not isinstance(evaluation, dict):
        raise DetectionError(f"{path}: metrics.evaluation is missing")
    statistics = evaluation.get("sufficient_statistics")
    populations = evaluation.get("populations")
    corpus = evaluation.get("corpus")
    detector = evaluation.get("detector")
    evaluator = evaluation.get("evaluator")
    if not isinstance(statistics, dict) or not isinstance(populations, dict):
        raise DetectionError(f"{path}: metrics.evaluation statistics are missing")
    if (
        not isinstance(corpus, dict)
        or not isinstance(detector, dict)
        or not isinstance(evaluator, dict)
    ):
        raise DetectionError(f"{path}: metrics.evaluation identities are missing")

    true_positives = _integer(statistics, "true_positives", path)
    false_positives = _integer(statistics, "false_positives", path)
    true_negatives = _integer(statistics, "true_negatives", path)
    false_negatives = _integer(statistics, "false_negatives", path)
    actual_positive = true_positives + false_negatives
    actual_negative = false_positives + true_negatives
    predicted_positive = true_positives + false_positives
    if populations.get("actual_positive") != actual_positive:
        raise DetectionError(f"{path}: actual_positive does not match sufficient statistics")
    if populations.get("actual_negative") != actual_negative:
        raise DetectionError(f"{path}: actual_negative does not match sufficient statistics")
    if populations.get("predicted_positive") != predicted_positive:
        raise DetectionError(f"{path}: predicted_positive does not match sufficient statistics")

    sample_size = payload.get("sample_size")
    if not isinstance(sample_size, int) or isinstance(sample_size, bool):
        raise DetectionError(f"{path}: metrics.sample_size must be an integer")
    if sample_size != actual_positive + actual_negative:
        raise DetectionError(f"{path}: sample_size does not match the confusion matrix")

    evaluation_unit = payload.get("evaluation_unit", evaluation.get("unit"))
    if evaluation_unit not in {"event", "scenario", "finding", "incident"}:
        raise DetectionError(f"{path}: invalid evaluation unit")
    measured_at = payload.get("measured_at")
    method = payload.get("method")
    limitations = payload.get("limitations")
    if not isinstance(measured_at, str) or not measured_at:
        raise DetectionError(f"{path}: metrics.measured_at is missing")
    if not isinstance(method, str) or not method:
        raise DetectionError(f"{path}: metrics.method is missing")
    if not isinstance(limitations, list) or not all(isinstance(item, str) for item in limitations):
        raise DetectionError(f"{path}: metrics.limitations must be a string array")

    return DetectionMetrics(
        detection_id=detection_id,
        title=title,
        domain=domain,
        status=status,
        lifecycle_state=str(payload.get("lifecycle_state", status)),
        evaluation_unit=str(evaluation_unit),
        sample_size=sample_size,
        true_positives=true_positives,
        false_positives=false_positives,
        true_negatives=true_negatives,
        false_negatives=false_negatives,
        candidate_query_hits=_integer(evaluation, "candidate_query_hits", path),
        completed_findings=_integer(evaluation, "completed_findings", path),
        precision=_number(payload, "precision", path),
        recall=_number(payload, "recall", path),
        false_positive_rate=_number(payload, "false_positive_rate", path),
        latency_ms_p50=_number(payload, "latency_ms_p50", path) or 0.0,
        latency_ms_p95=_number(payload, "latency_ms_p95", path) or 0.0,
        measured_at=measured_at,
        method=method,
        limitations=tuple(limitations),
        corpus_id=str(corpus.get("id", "")),
        corpus_sha256=str(corpus.get("sha256", "")),
        detector_version=str(detector.get("version", "")),
        evaluator_version=str(evaluator.get("version", "")),
        path=(path / "metrics.json").relative_to(root),
    )


def load_detection_metrics(root: Path = config.ROOT) -> list[DetectionMetrics]:
    """Load metrics for every active detection in the canonical inventory."""
    inventory = load_inventory(root)
    metrics: list[DetectionMetrics] = []
    for record in inventory.active:
        metrics.append(_load_one(record.path, root))
    if not metrics:
        raise DetectionError("No active detection metrics found")
    return sorted(metrics, key=lambda item: item.detection_id)


def _display(value: float | None, digits: int = 2) -> str:
    return f"{value:.{digits}f}" if value is not None else "undefined"


def render_metrics_report(metrics: Sequence[DetectionMetrics]) -> str:
    """Render a deterministic Markdown report from committed metrics."""
    event_cases = sum(item.sample_size for item in metrics if item.evaluation_unit == "event")
    scenario_cases = sum(item.sample_size for item in metrics if item.evaluation_unit == "scenario")
    lines = [
        "# Detection Metrics",
        "",
        "Generated by `edl detection report`. Do not edit by hand.",
        "",
        "**Scope:** Author-visible synthetic fixture replay against OpenSearch. These are not",
        "production measurements. Counts are sufficient statistics; precision, recall, and",
        "false-positive rate use different denominators.",
        "",
        f"- Active detections: {len(metrics)}",
        f"- Event-level cases: {event_cases}",
        f"- Scenario-level cases: {scenario_cases}",
        "",
        "| Detection | Domain | Status | Unit | TP | FP | TN | FN | Precision | Recall | "
        "FPR | p95 ms |",
        "|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in metrics:
        lines.append(
            f"| `{item.detection_id}` | {item.domain} | {item.status} | "
            f"{item.evaluation_unit} | {item.true_positives} | {item.false_positives} | "
            f"{item.true_negatives} | {item.false_negatives} | "
            f"{_display(item.precision)} | {_display(item.recall)} | "
            f"{_display(item.false_positive_rate)} | {item.latency_ms_p95:.1f} |"
        )

    lines.extend(
        [
            "",
            "## Method",
            "",
            "The runner normalizes author-visible fixtures, writes them to a temporary",
            "OpenSearch index, executes the committed native query, and compares returned",
            "documents with expected positive, negative, and benign classifications.",
            "Correlation detections are evaluated at scenario level. Candidate query hits are",
            "recorded separately from completed scenario findings.",
            "",
            "## Detection details",
            "",
        ]
    )
    for item in metrics:
        lines.extend(
            [
                f"### {item.detection_id}: {item.title}",
                "",
                f"- Method: {item.method}",
                f"- Unit: {item.evaluation_unit}",
                f"- Cases: {item.sample_size}",
                f"- Confusion matrix: TP={item.true_positives}, FP={item.false_positives}, "
                f"TN={item.true_negatives}, FN={item.false_negatives}",
                f"- Candidate query hits: {item.candidate_query_hits}",
                f"- Completed findings: {item.completed_findings}",
                f"- Corpus: `{item.corpus_id}` ({item.corpus_sha256[:12]}...)",
                f"- Evaluator: {item.evaluator_version}; detector version: {item.detector_version}",
                "- Limitations:",
            ]
        )
        lines.extend(f"  - {limitation}" for limitation in item.limitations)
        lines.append("")

    lines.extend(
        [
            "## Limitations",
            "",
            "- Metrics measure author-visible synthetic fixtures, not production traffic or",
            "  adversary prevalence.",
            "- Latency is local OpenSearch query time and is not representative of production",
            "  latency.",
            "- Sigma rules are not executed; the native OpenSearch query is the tested path.",
            "- Observation independence is not established for correlated events.",
            "- Sample sizes are small and should be read with the per-detection caveats.",
            "",
        ]
    )
    return "\n".join(lines)


def write_metrics_report(path: Path, metrics: Sequence[DetectionMetrics]) -> Path:
    """Write the generated metrics report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_metrics_report(metrics) + "\n", encoding="utf-8")
    return path


def metrics_report_is_current(path: Path, metrics: Sequence[DetectionMetrics]) -> bool:
    """Return whether the committed report matches the current metrics."""
    if not path.exists():
        return False
    return path.read_text(encoding="utf-8").strip() == render_metrics_report(metrics).strip()
