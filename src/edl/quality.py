"""Detection quality metrics, confidence intervals, scorecards, and debt."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import config
from .artifacts import discover_artifacts
from .errors import DetectionError, ValidationError
from .loader import load_json, load_mapping


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Return a Wilson score interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 1.0)
    if successes < 0 or successes > total:
        raise DetectionError("successes must be between zero and total")
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt((p * (1 - p) / total) + (z * z / (4 * total * total))) / denominator
    return (max(0.0, centre - margin), min(1.0, centre + margin))


DOMAIN_EVENT_FACTOR = {
    "identity": 1.0,
    "cloud": 0.2,
    "endpoint": 0.5,
    "saas": 0.3,
    "network": 2.0,
    "kubernetes": 0.05,
    "agent": 0.01,
}

PREVALENCE_ASSUMPTION = 0.001
DAILY_EVENTS = 1_000_000
COST_PER_ALERT_USD = 0.02


@dataclass(frozen=True)
class Scorecard:
    detection_id: str
    title: str
    domain: str
    owner: str
    status: str
    score: float
    precision: float
    recall: float
    false_positive_rate: float
    p95_ms: float
    drift_status: str


def raw_metrics_paths(root: Path = config.ROOT) -> list[Path]:
    return [
        ref.path / "metrics.json"
        for ref in discover_artifacts(root)
        if ref.kind == "detection" and "_template" not in ref.path.parts
    ]


def _quality_block(meta: dict[str, Any], metrics: dict[str, Any]) -> dict[str, Any]:
    sample_size = int(metrics["sample_size"])
    precision = float(metrics["precision"])
    recall = float(metrics["recall"])
    fpr = float(metrics["false_positive_rate"])
    domain = str(meta.get("domain", "identity"))
    factor = DOMAIN_EVENT_FACTOR.get(domain, 0.5)
    prevalence = float(meta.get("quality", {}).get("prevalence_assumption", PREVALENCE_ASSUMPTION))
    alerts_per_10k = prevalence * 10000
    estimated_per_day = alerts_per_10k * DAILY_EVENTS / 10000 * factor
    precision_ci = wilson_interval(round(precision * sample_size), sample_size)
    recall_ci = wilson_interval(round(recall * sample_size), sample_size)
    fpr_ci = wilson_interval(round(fpr * sample_size), sample_size)
    return {
        "prevalence_assumption": prevalence,
        "holdout_size": int(
            meta.get("quality", {}).get("holdout_size", metrics.get("holdout_size", 0))
        ),
        "mutation_cases": int(
            meta.get("quality", {}).get("mutation_cases", metrics.get("mutation_cases", 8))
        ),
        "alerts_per_10k_events": round(alerts_per_10k, 4),
        "estimated_alerts_per_day": round(estimated_per_day, 4),
        "cost_per_alert_usd": COST_PER_ALERT_USD,
        "drift_status": str(meta.get("quality", {}).get("drift_status", "clean")),
        "lifecycle_state": str(meta.get("status", "tested")),
        "confidence_intervals": {
            "precision": {
                "method": "wilson",
                "level": 0.95,
                "lower": round(precision_ci[0], 6),
                "upper": round(precision_ci[1], 6),
            },
            "recall": {
                "method": "wilson",
                "level": 0.95,
                "lower": round(recall_ci[0], 6),
                "upper": round(recall_ci[1], 6),
            },
            "false_positive_rate": {
                "method": "wilson",
                "level": 0.95,
                "lower": round(fpr_ci[0], 6),
                "upper": round(fpr_ci[1], 6),
            },
        },
    }


def upgrade_metrics(root: Path = config.ROOT) -> list[Path]:
    """Add v2 quality fields to every committed metrics file."""
    written: list[Path] = []
    for metrics_path in raw_metrics_paths(root):
        meta = load_mapping(metrics_path.parent / "meta.yaml")
        metrics = load_json(metrics_path)
        if not isinstance(metrics, dict):
            raise DetectionError(f"{metrics_path}: metrics must be an object")
        metrics.update(_quality_block(meta, metrics))
        limitations = metrics.get("limitations")
        if not isinstance(limitations, list):
            limitations = []
        if not any("prevalence" in str(item).lower() for item in limitations):
            limitations.append(
                "Prevalence and cost are assumptions for planning, not measured production values."
            )
        metrics["limitations"] = limitations
        metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
        written.append(metrics_path)
    return written


def _load_scorecard(path: Path, root: Path) -> Scorecard:
    meta = load_mapping(path.parent / "meta.yaml")
    metrics = load_json(path)
    if not isinstance(metrics, dict):
        raise DetectionError(f"{path}: metrics must be an object")
    precision = float(metrics.get("precision", 0.0))
    recall = float(metrics.get("recall", 0.0))
    fpr = float(metrics.get("false_positive_rate", 0.0))
    coverage = 1.0 if metrics.get("holdout_size", 0) else 0.0
    score = round((precision * 0.35 + recall * 0.35 + (1 - fpr) * 0.2 + coverage * 0.1) * 100, 2)
    return Scorecard(
        detection_id=str(meta.get("id", path.parent.name)),
        title=str(meta.get("title", "")),
        domain=str(meta.get("domain", "")),
        owner=str(meta.get("owner", "")),
        status=str(meta.get("status", "")),
        score=score,
        precision=precision,
        recall=recall,
        false_positive_rate=fpr,
        p95_ms=float(metrics.get("latency_ms_p95", 0.0)),
        drift_status=str(metrics.get("drift_status", "unknown")),
    )


def load_scorecards(root: Path = config.ROOT) -> list[Scorecard]:
    cards = [_load_scorecard(path, root) for path in raw_metrics_paths(root)]
    return sorted(cards, key=lambda item: (-item.score, item.detection_id))


def render_scorecards(cards: list[Scorecard]) -> str:
    lines = [
        "# Detection Scorecards",
        "",
        "Generated by `edl quality scorecards`. Do not edit by hand.",
        "",
        "Score: 35% precision, 35% recall, 20% specificity, 10% holdout coverage.",
        "",
        "| Detection | Domain | Owner | State | Score | Precision | Recall | FPR | "
        "p95 ms | Drift |",
        "|---|---|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for card in cards:
        lines.append(
            f"| `{card.detection_id}` | {card.domain} | {card.owner} | {card.status} | "
            f"{card.score:.2f} | {card.precision:.2f} | {card.recall:.2f} | "
            f"{card.false_positive_rate:.2f} | {card.p95_ms:.1f} | {card.drift_status} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_scorecards(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_scorecards(load_scorecards(root)), encoding="utf-8")
    return path


def render_debt_register(root: Path = config.ROOT) -> str:
    lines = [
        "# Detection Debt Register",
        "",
        "Generated by `edl quality debt`. Do not edit by hand.",
        "",
        "| Detection | Owner | State | Debt | Action |",
        "|---|---|---|---|---|",
    ]
    for path in raw_metrics_paths(root):
        meta = load_mapping(path.parent / "meta.yaml")
        metrics = load_json(path)
        detection_id = str(meta.get("id", path.parent.name))
        owner = str(meta.get("owner", ""))
        status = str(meta.get("status", ""))
        debts: list[str] = []
        actions: list[str] = []
        if status != "production":
            debts.append("not in production")
            actions.append("complete shadow, holdout, and promotion review")
        if not metrics.get("holdout_size"):
            debts.append("no sealed holdout")
            actions.append("add a sealed holdout corpus")
        if metrics.get("mutation_cases", 0) < 1:
            debts.append("no mutation cases")
            actions.append("run the mutation suite")
        if metrics.get("drift_status", "unknown") != "clean":
            debts.append("drift status is not clean")
            actions.append("review telemetry health and dependent sources")
        if float(metrics.get("latency_ms_p95", 0.0)) > 50:
            debts.append("p95 latency above 50 ms in the lab")
            actions.append("inspect query shape and index mappings")
        if not debts:
            debts.append("none")
            actions.append("maintain review cadence")
        lines.append(
            f"| `{detection_id}` | {owner} | {status} | {'; '.join(debts)} | {'; '.join(actions)} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_debt_register(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_debt_register(root), encoding="utf-8")
    return path


def quality_summary(root: Path = config.ROOT) -> dict[str, Any]:
    cards = load_scorecards(root)
    production = [card for card in cards if card.status == "production"]
    return {
        "detections": len(cards),
        "production": len(production),
        "average_score": round(sum(card.score for card in cards) / len(cards), 2) if cards else 0.0,
        "lowest_score": min((card.score for card in cards), default=0.0),
        "drifted": sum(card.drift_status != "clean" for card in cards),
    }


def load_quality_metadata(path: Path) -> dict[str, Any]:
    try:
        data = load_mapping(path)
    except ValidationError as exc:
        raise DetectionError(str(exc)) from exc
    return data
