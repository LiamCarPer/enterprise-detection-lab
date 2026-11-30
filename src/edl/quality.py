"""Evidence profiles, scorecards, and detection debt."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Literal

from . import __version__, config
from .errors import DetectionError, ValidationError
from .evaluation import (
    DAILY_EVENTS_ASSUMPTION,
    PREVALENCE_ASSUMPTION,
    ConfusionMatrix,
    confidence_intervals,
    prevalence_projection,
)
from .inventory import load_inventory
from .loader import load_json, load_mapping
from .metrics import DetectionMetrics, load_detection_metrics

EvidenceState = Literal[
    "passed",
    "failed",
    "not_executed",
    "not_applicable",
    "insufficient_evidence",
    "stale",
]
ReviewState = Literal["current", "due", "overdue", "missing"]
PromotionState = Literal["eligible", "blocked", "not_candidate"]


@dataclass(frozen=True)
class EvidenceRecord:
    state: EvidenceState
    detail: str
    executed_cases: int = 0
    applicable_cases: int = 0
    evaluated_at: str | None = None


@dataclass(frozen=True)
class EvidenceProfile:
    detection_id: str
    title: str
    domain: str
    status: str
    lifecycle_state: str
    unit: str
    matrix: ConfusionMatrix
    precision: float | None
    recall: float | None
    false_positive_rate: float | None
    intervals: dict[str, Any]
    corpus_id: str
    corpus_sha256: str
    evaluator_version: str
    holdout: EvidenceRecord
    mutation: EvidenceRecord
    drift: EvidenceRecord
    review: ReviewState
    promotion: PromotionState
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def fixture(self) -> EvidenceRecord:
        if self.matrix.false_negatives == 0 and self.matrix.false_positives == 0:
            return EvidenceRecord(
                "passed",
                "No false negatives or false positives in the fixture evaluation.",
                self.matrix.sample_size,
                self.matrix.sample_size,
            )
        return EvidenceRecord(
            "failed",
            f"FN={self.matrix.false_negatives} FP={self.matrix.false_positives}",
            self.matrix.sample_size,
            self.matrix.sample_size,
        )


def evidence_path(root: Path, detection_id: str, kind: str) -> Path:
    return root / "reports" / "evidence" / detection_id / f"{kind}.json"


def _load_evidence(
    root: Path,
    detection_id: str,
    kind: str,
    *,
    expected_corpus: str,
    check_corpus: bool = True,
) -> EvidenceRecord:
    path = evidence_path(root, detection_id, kind)
    if not path.is_file():
        return EvidenceRecord("not_executed", f"{kind} evidence is missing.")
    try:
        data = load_json(path)
    except ValidationError as exc:
        return EvidenceRecord("insufficient_evidence", str(exc))
    if not isinstance(data, dict):
        return EvidenceRecord("insufficient_evidence", "Evidence must be an object.")
    status = str(data.get("status", ""))
    if status == "not_applicable":
        return EvidenceRecord("not_applicable", str(data.get("detail", "Not applicable.")))
    if status == "not_executed":
        return EvidenceRecord("not_executed", str(data.get("detail", "Not executed.")))
    if status not in {"passed", "failed"}:
        return EvidenceRecord("insufficient_evidence", f"Unknown evidence status {status!r}.")
    if data.get("evaluator_version") != __version__:
        return EvidenceRecord("stale", "Evidence was produced by another evaluator version.")
    if check_corpus and data.get("corpus_sha256") != expected_corpus:
        return EvidenceRecord("stale", "Evidence corpus does not match the committed corpus.")
    executed = data.get("executed_cases", 0)
    applicable = data.get("applicable_cases", 0)
    if not isinstance(executed, int) or not isinstance(applicable, int) or applicable < 0:
        return EvidenceRecord("insufficient_evidence", "Evidence case counts are invalid.")
    if applicable == 0:
        return EvidenceRecord("not_applicable", "No applicable cases.")
    if executed < applicable:
        return EvidenceRecord("insufficient_evidence", "Not all applicable cases were executed.")
    return EvidenceRecord(
        "passed" if status == "passed" else "failed",
        str(data.get("detail", "")),
        executed,
        applicable,
        str(data.get("evaluated_at", "")) or None,
    )


def _review_state(review_date: str) -> ReviewState:
    if not review_date:
        return "missing"
    try:
        review = date.fromisoformat(review_date)
    except ValueError:
        return "missing"
    today = date.today()
    if review < today:
        return "overdue"
    if (review - today).days <= 30:
        return "due"
    return "current"


def _promotion_state(
    status: str,
    fixture: EvidenceRecord,
    holdout: EvidenceRecord,
    mutation: EvidenceRecord,
    drift: EvidenceRecord,
    review: ReviewState,
) -> tuple[PromotionState, tuple[str, ...]]:
    if status != "production":
        return "not_candidate", ("Not a lab-promoted candidate.",)
    reasons: list[str] = []
    for label, record in (
        ("fixture", fixture),
        ("holdout", holdout),
        ("mutation", mutation),
        ("drift", drift),
    ):
        if record.state != "passed":
            reasons.append(f"{label} evidence is {record.state}: {record.detail}")
    if review not in {"current", "due"}:
        reasons.append(f"review state is {review}")
    return ("blocked" if reasons else "eligible"), tuple(reasons)


def _profile(metrics: DetectionMetrics, root: Path, inventory=None) -> EvidenceProfile:
    inventory = inventory or load_inventory(root)
    record = inventory.by_id.get(metrics.detection_id)
    if record is None:
        raise DetectionError(f"Detection not in inventory: {metrics.detection_id}")
    matrix = ConfusionMatrix(
        metrics.true_positives,
        metrics.false_positives,
        metrics.true_negatives,
        metrics.false_negatives,
    )
    if matrix.precision != metrics.precision or matrix.recall != metrics.recall:
        raise DetectionError(f"{metrics.detection_id}: aggregate metrics do not match counts")
    if matrix.false_positive_rate != metrics.false_positive_rate:
        raise DetectionError(f"{metrics.detection_id}: FPR does not match counts")
    holdout = _load_evidence(
        root,
        metrics.detection_id,
        "holdout",
        expected_corpus=metrics.corpus_sha256,
    )
    mutation = _load_evidence(
        root,
        metrics.detection_id,
        "mutation",
        expected_corpus=metrics.corpus_sha256,
    )
    drift = _load_evidence(
        root,
        metrics.detection_id,
        "drift",
        expected_corpus="",
        check_corpus=False,
    )
    review = _review_state(record.review_date)
    fixture = EvidenceRecord(
        "passed" if matrix.false_negatives == 0 and matrix.false_positives == 0 else "failed",
        f"FN={matrix.false_negatives} FP={matrix.false_positives}",
        matrix.sample_size,
        matrix.sample_size,
    )
    promotion, reasons = _promotion_state(record.status, fixture, holdout, mutation, drift, review)
    return EvidenceProfile(
        detection_id=metrics.detection_id,
        title=metrics.title,
        domain=metrics.domain,
        status=record.status,
        lifecycle_state=record.promotion_state,
        unit=metrics.evaluation_unit,
        matrix=matrix,
        precision=matrix.precision,
        recall=matrix.recall,
        false_positive_rate=matrix.false_positive_rate,
        intervals=confidence_intervals(matrix),
        corpus_id=metrics.corpus_id,
        corpus_sha256=metrics.corpus_sha256,
        evaluator_version=metrics.evaluator_version,
        holdout=holdout,
        mutation=mutation,
        drift=drift,
        review=review,
        promotion=promotion,
        reasons=reasons,
    )


def load_evidence_profiles(root: Path = config.ROOT) -> list[EvidenceProfile]:
    """Load multidimensional evidence profiles for every active detection."""
    metrics = load_detection_metrics(root)
    inventory = load_inventory(root)
    return sorted(
        (_profile(item, root, inventory) for item in metrics),
        key=lambda item: item.detection_id,
    )


def _fmt(value: float | None, digits: int = 2) -> str:
    return f"{value:.{digits}f}" if value is not None else "undefined"


def _interval_text(payload: dict[str, Any] | None) -> str:
    if not payload:
        return "undefined"
    return f"{payload['lower']:.2f}-{payload['upper']:.2f}"


def render_scorecards(profiles: list[EvidenceProfile]) -> str:
    lines = [
        "# Detection Evidence Profiles",
        "",
        "Generated by `edl quality scorecards`. Do not edit by hand.",
        "",
        "No weighted score is used. Promotion eligibility requires passing fixture, holdout,",
        "mutation, drift, and review evidence. Missing evidence is not treated as success.",
        "",
        "| Detection | State | Unit | TP/FP/TN/FN | Precision | Recall | FPR | Holdout | "
        "Mutation | Drift | Review | Promotion |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for profile in profiles:
        matrix = profile.matrix
        lines.append(
            f"| `{profile.detection_id}` | {profile.lifecycle_state} | {profile.unit} | "
            f"{matrix.true_positives}/{matrix.false_positives}/{matrix.true_negatives}/"
            f"{matrix.false_negatives} | "
            f"{_fmt(profile.precision)} ({_interval_text(profile.intervals.get('precision'))}) | "
            f"{_fmt(profile.recall)} ({_interval_text(profile.intervals.get('recall'))}) | "
            f"{_fmt(profile.false_positive_rate)} "
            f"({_interval_text(profile.intervals.get('false_positive_rate'))}) | "
            f"{profile.holdout.state} | {profile.mutation.state} | {profile.drift.state} | "
            f"{profile.review} | {profile.promotion} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_scorecards(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_scorecards(load_evidence_profiles(root)), encoding="utf-8")
    return path


def render_debt_register(root: Path = config.ROOT) -> str:
    lines = [
        "# Detection Debt Register",
        "",
        "Generated by `edl quality debt`. Do not edit by hand.",
        "",
        "| Detection | State | Debt | Action |",
        "|---|---|---|---|",
    ]
    for profile in load_evidence_profiles(root):
        debts: list[str] = []
        actions: list[str] = []
        if profile.status != "production":
            debts.append("not lab-promoted")
            actions.append("complete the promotion evidence review")
        for label, record in (
            ("holdout", profile.holdout),
            ("mutation", profile.mutation),
            ("drift", profile.drift),
        ):
            if record.state != "passed":
                debts.append(f"{label}: {record.state}")
                actions.append(f"provide {label} evidence")
        if profile.review != "current":
            debts.append(f"review: {profile.review}")
            actions.append("complete the review")
        if not debts:
            debts.append("none")
            actions.append("maintain review cadence")
        lines.append(
            f"| `{profile.detection_id}` | {profile.lifecycle_state} | "
            f"{'; '.join(debts)} | {'; '.join(actions)} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_debt_register(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_debt_register(root), encoding="utf-8")
    return path


def quality_summary(root: Path = config.ROOT) -> dict[str, Any]:
    profiles = load_evidence_profiles(root)
    inventory = load_inventory(root)
    return {
        "active_detections": len(profiles),
        "lab_promoted": sum(profile.status == "production" for profile in profiles),
        "eligible": sum(profile.promotion == "eligible" for profile in profiles),
        "blocked": sum(profile.promotion == "blocked" for profile in profiles),
        "not_candidate": sum(profile.promotion == "not_candidate" for profile in profiles),
        "holdout": {
            state: sum(profile.holdout.state == state for profile in profiles)
            for state in (
                "passed",
                "failed",
                "not_executed",
                "not_applicable",
                "insufficient_evidence",
                "stale",
            )
        },
        "mutation": {
            state: sum(profile.mutation.state == state for profile in profiles)
            for state in (
                "passed",
                "failed",
                "not_executed",
                "not_applicable",
                "insufficient_evidence",
                "stale",
            )
        },
        "drift": {
            state: sum(profile.drift.state == state for profile in profiles)
            for state in (
                "passed",
                "failed",
                "not_executed",
                "not_applicable",
                "insufficient_evidence",
                "stale",
            )
        },
        "inventory": inventory.counts(),
    }


def recompute_derived_metrics(root: Path = config.ROOT) -> list[Path]:
    """Recompute derived fields from committed sufficient statistics.

    This never invents counts. Metrics without an `evaluation.sufficient_statistics`
    block are rejected.
    """
    written: list[Path] = []
    for metrics in load_detection_metrics(root):
        matrix = ConfusionMatrix(
            metrics.true_positives,
            metrics.false_positives,
            metrics.true_negatives,
            metrics.false_negatives,
        )
        path = root / metrics.path
        payload = load_json(path)
        if not isinstance(payload, dict):
            raise DetectionError(f"{path}: metrics must be an object")
        projection = prevalence_projection(
            matrix,
            prevalence=PREVALENCE_ASSUMPTION,
            unit=metrics.evaluation_unit,  # type: ignore[arg-type]
            daily_units=DAILY_EVENTS_ASSUMPTION,
        )
        payload["precision"] = matrix.precision
        payload["recall"] = matrix.recall
        payload["false_positive_rate"] = matrix.false_positive_rate
        payload["sample_size"] = matrix.sample_size
        payload["confidence_intervals"] = confidence_intervals(matrix)
        payload["alerts_per_10k_units"] = projection["alerts_per_10k_units"]
        payload["alerts_per_10k_events"] = (
            projection["alerts_per_10k_units"] if metrics.evaluation_unit == "event" else None
        )
        payload["estimated_alerts_per_day"] = projection["estimated_alerts_per_day"]
        payload["prevalence_adjusted_precision"] = projection["prevalence_adjusted_precision"]
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        written.append(path)
    return written


def load_quality_metadata(path: Path) -> dict[str, Any]:
    try:
        data = load_mapping(path)
    except ValidationError as exc:
        raise DetectionError(str(exc)) from exc
    return data


# Backward-compatible name used by the v1.0.0 CLI tests. It now requires sufficient
# statistics and never reconstructs counts from aggregate values.
upgrade_metrics = recompute_derived_metrics
