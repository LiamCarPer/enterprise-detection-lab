"""Observability-aware detection health and recovery validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from . import config
from .inventory import load_inventory
from .loader import load_mapping
from .telemetry import load_sources

AssuranceState = Literal["healthy", "degraded", "blind", "unknown"]


@dataclass(frozen=True)
class HealthObservation:
    source: str
    available: bool = True
    event_classes: tuple[str, ...] = ()
    missing_fields: tuple[str, ...] = ()
    schema_ok: bool = True
    freshness_seconds: int = 0
    duplicate_rate: float = 0.0
    identity_enrichment: bool = True
    authorization_context: bool = True
    recovery_verified: bool = True


@dataclass(frozen=True)
class DetectionHealth:
    detection_id: str
    state: AssuranceState
    reasons: tuple[str, ...]
    sources: tuple[str, ...]


@dataclass
class HealthReport:
    detections: list[DetectionHealth] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {
            state: sum(item.state == state for item in self.detections)
            for state in ("healthy", "degraded", "blind", "unknown")
        }


def _requirements(root: Path) -> dict[str, dict[str, tuple[str, ...]]]:
    requirements: dict[str, dict[str, tuple[str, ...]]] = {}
    for record in load_inventory(root).active:
        meta = load_mapping(record.path / "meta.yaml")
        by_source: dict[str, set[str]] = {}
        for telemetry in meta.get("telemetry", []):
            if not isinstance(telemetry, dict):
                continue
            source = str(telemetry.get("source", ""))
            if not source:
                continue
            fields = by_source.setdefault(source, set())
            for name in telemetry.get("required_fields", []):
                fields.add(str(name))
        requirements[record.id] = {
            source: tuple(sorted(fields)) for source, fields in by_source.items()
        }
    return requirements


def default_observations(root: Path = config.ROOT) -> dict[str, HealthObservation]:
    return {
        source.id: HealthObservation(
            source=source.id,
            available=source.status in {"sampled", "ingested", "validated"},
            event_classes=tuple(str(item) for item in source.data.get("event_classes", [])),
        )
        for source in load_sources(root)
    }


def evaluate_detection_health(
    root: Path = config.ROOT,
    observations: dict[str, HealthObservation] | None = None,
) -> HealthReport:
    observed = observations if observations is not None else default_observations(root)
    report = HealthReport()
    for detection_id, requirements in _requirements(root).items():
        reasons: list[str] = []
        state: AssuranceState = "healthy"
        for source, required_fields in requirements.items():
            observation = observed.get(source)
            if observation is None:
                state = "unknown" if state == "healthy" else state
                reasons.append(f"{source}: no health evidence")
                continue
            if not observation.available:
                state = "blind"
                reasons.append(f"{source}: source unavailable")
                continue
            if not observation.schema_ok:
                state = "blind"
                reasons.append(f"{source}: schema incompatible")
            missing = sorted(set(required_fields) & set(observation.missing_fields))
            if missing:
                state = "blind"
                reasons.append(f"{source}: missing required fields {', '.join(missing)}")
            if observation.freshness_seconds > 900 and state == "healthy":
                state = "degraded"
                reasons.append(f"{source}: delivery freshness exceeds 900 seconds")
            if observation.duplicate_rate > 0.01 and state == "healthy":
                state = "degraded"
                reasons.append(f"{source}: duplicate rate exceeds 1 percent")
            if not observation.identity_enrichment and "AGT" in detection_id:
                state = "degraded" if state == "healthy" else state
                reasons.append(f"{source}: identity enrichment unavailable")
            if not observation.authorization_context and "AGT" in detection_id:
                state = "degraded" if state == "healthy" else state
                reasons.append(f"{source}: authorization context unavailable")
            if not observation.recovery_verified and state != "blind":
                state = "degraded"
                reasons.append(f"{source}: recovery is not verified")
        report.detections.append(
            DetectionHealth(
                detection_id=detection_id,
                state=state,
                reasons=tuple(dict.fromkeys(reasons)),
                sources=tuple(sorted(requirements)),
            )
        )
    return report


def render_health_report(report: HealthReport) -> str:
    counts = report.counts()
    lines = [
        "# Detection Health",
        "",
        "Generated by `edl health report`. Do not edit by hand.",
        "",
        f"- Healthy: {counts['healthy']}",
        f"- Degraded: {counts['degraded']}",
        f"- Blind: {counts['blind']}",
        f"- Unknown: {counts['unknown']}",
        "",
        "A healthy process is not the same as a healthy detection. Health reflects the",
        "observability required by the detection hypothesis. Blind detections cannot",
        "produce successful negative findings.",
        "",
        "| Detection | State | Sources | Reasons |",
        "|---|---|---|---|",
    ]
    for item in report.detections:
        lines.append(
            f"| `{item.detection_id}` | {item.state} | {', '.join(item.sources)} | "
            f"{'; '.join(item.reasons) or 'none'} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_health_report(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render_health_report(evaluate_detection_health(root, default_observations(root))),
        encoding="utf-8",
    )
    return path
