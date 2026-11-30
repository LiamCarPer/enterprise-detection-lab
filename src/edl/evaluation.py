"""Evaluation statistics, corpus identity, and prevalence projections."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .errors import DetectionError

EvaluationUnit = Literal["event", "scenario", "finding", "incident"]
SCHEMA_VERSION = "2"

_DEFAULT_LEVEL = 0.95
_Z = 1.96
PREVALENCE_ASSUMPTION = 0.001
DAILY_EVENTS_ASSUMPTION = 1_000_000


@dataclass(frozen=True)
class ConfusionMatrix:
    """Integer sufficient statistics for one binary evaluation."""

    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int

    def __post_init__(self) -> None:
        for name, value in (
            ("true_positives", self.true_positives),
            ("false_positives", self.false_positives),
            ("true_negatives", self.true_negatives),
            ("false_negatives", self.false_negatives),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise DetectionError(f"{name} must be a non-negative integer")

    @property
    def actual_positive(self) -> int:
        return self.true_positives + self.false_negatives

    @property
    def actual_negative(self) -> int:
        return self.false_positives + self.true_negatives

    @property
    def predicted_positive(self) -> int:
        return self.true_positives + self.false_positives

    @property
    def sample_size(self) -> int:
        return self.actual_positive + self.actual_negative

    @property
    def precision(self) -> float | None:
        return self.true_positives / self.predicted_positive if self.predicted_positive else None

    @property
    def recall(self) -> float | None:
        return self.true_positives / self.actual_positive if self.actual_positive else None

    @property
    def false_positive_rate(self) -> float | None:
        return self.false_positives / self.actual_negative if self.actual_negative else None

    def as_dict(self) -> dict[str, int]:
        return {
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
        }

    def populations(self) -> dict[str, int]:
        return {
            "actual_positive": self.actual_positive,
            "actual_negative": self.actual_negative,
            "predicted_positive": self.predicted_positive,
        }


def wilson_interval(
    successes: int,
    total: int,
    *,
    level: float = _DEFAULT_LEVEL,
) -> tuple[float, float] | None:
    """Return a Wilson interval or None when the denominator is zero."""
    if total <= 0:
        return None
    if successes < 0 or successes > total:
        raise DetectionError("successes must be between zero and total")
    if level <= 0 or level >= 1:
        raise DetectionError("confidence level must be between zero and one")
    z = _Z
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt((p * (1 - p) / total) + (z * z / (4 * total * total))) / denominator
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def interval_payload(successes: int, total: int) -> dict[str, Any] | None:
    """Return a serializable interval object or None for an undefined metric."""
    bounds = wilson_interval(successes, total)
    if bounds is None:
        return None
    return {
        "method": "wilson",
        "level": _DEFAULT_LEVEL,
        "lower": round(bounds[0], 6),
        "upper": round(bounds[1], 6),
    }


def confidence_intervals(matrix: ConfusionMatrix) -> dict[str, Any]:
    """Return metric-specific intervals from their own denominators."""
    return {
        "precision": interval_payload(matrix.true_positives, matrix.predicted_positive),
        "recall": interval_payload(matrix.true_positives, matrix.actual_positive),
        "false_positive_rate": interval_payload(matrix.false_positives, matrix.actual_negative),
    }


def prevalence_projection(
    matrix: ConfusionMatrix,
    *,
    prevalence: float,
    unit: EvaluationUnit,
    daily_units: int | None,
) -> dict[str, Any]:
    """Project alert volume and prevalence-adjusted precision.

    Scenario prevalence is not silently applied to event volume. The projection unit is
    explicit, and daily estimates are available only for event-level evaluation.
    """
    if prevalence < 0 or prevalence > 1:
        raise DetectionError("prevalence must be between zero and one")
    recall = matrix.recall
    fpr = matrix.false_positive_rate
    if recall is None or fpr is None:
        return {
            "prevalence_assumption": prevalence,
            "projection_unit": unit,
            "alerts_per_10k_units": None,
            "estimated_alerts_per_day": None,
            "prevalence_adjusted_precision": None,
            "cost_basis": "unavailable",
        }
    expected_rate = prevalence * recall + (1 - prevalence) * fpr
    ppv = (prevalence * recall) / expected_rate if expected_rate > 0 else None
    daily = expected_rate * daily_units if unit == "event" and daily_units is not None else None
    return {
        "prevalence_assumption": prevalence,
        "projection_unit": unit,
        "alerts_per_10k_units": round(expected_rate * 10000, 4),
        "estimated_alerts_per_day": round(daily, 4) if daily is not None else None,
        "prevalence_adjusted_precision": round(ppv, 6) if ppv is not None else None,
        "cost_basis": "hypothetical",
    }


def corpus_digest(package_path: Path) -> str:
    """Return a deterministic digest for the fixtures and native query."""
    material: list[dict[str, str]] = []
    relative_paths = [
        "fixtures/positive.json",
        "fixtures/negative.json",
        "fixtures/benign.json",
        "queries/opensearch.json",
    ]
    for relative in relative_paths:
        path = package_path / relative
        if not path.is_file():
            raise DetectionError(f"Corpus file not found: {path}")
        material.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def corpus_id(detection_id: str) -> str:
    return f"{detection_id.lower()}-fixtures-v1"
