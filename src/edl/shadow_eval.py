"""Versioned incumbent/candidate shadow comparison."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from . import config
from .loader import load_mapping

FindingKey = tuple[str, str, str]
Decision = Literal["promote", "reject", "inconclusive"]


@dataclass(frozen=True)
class DetectorVersion:
    detection_id: str
    version: str
    digest: str
    findings: frozenset[FindingKey]
    evidence_completeness: float
    attribution_correct: int
    attribution_total: int
    latency_ms_p95: float
    resource_units: float
    telemetry_complete: bool = True

    @property
    def attribution_accuracy(self) -> float:
        return self.attribution_correct / self.attribution_total if self.attribution_total else 0.0


@dataclass(frozen=True)
class ShadowPolicy:
    max_recall_drop: float = 0.0
    max_false_increase: int = 0
    min_evidence_completeness: float = 0.95
    min_attribution_accuracy: float = 0.95
    require_complete_telemetry: bool = True


@dataclass(frozen=True)
class ShadowComparison:
    incumbent: DetectorVersion
    candidate: DetectorVersion
    true_positives: int
    incumbent_false_positives: int
    candidate_false_positives: int
    incumbent_misses: int
    candidate_misses: int
    new_findings: frozenset[FindingKey]
    removed_findings: frozenset[FindingKey]
    decision: Decision
    reasons: tuple[str, ...]


def _score(
    version: DetectorVersion,
    ground_truth: frozenset[FindingKey],
) -> tuple[int, int, int]:
    tp = len(version.findings & ground_truth)
    fp = len(version.findings - ground_truth)
    fn = len(ground_truth - version.findings)
    return tp, fp, fn


def _version(data: dict[str, Any], detection_id: str) -> DetectorVersion:
    return DetectorVersion(
        detection_id=detection_id,
        version=str(data["version"]),
        digest=str(data["digest"]),
        findings=frozenset(tuple(item) for item in data["findings"]),
        evidence_completeness=float(data["evidence_completeness"]),
        attribution_correct=int(data["attribution_correct"]),
        attribution_total=int(data["attribution_total"]),
        latency_ms_p95=float(data["latency_ms_p95"]),
        resource_units=float(data["resource_units"]),
        telemetry_complete=bool(data["telemetry_complete"]),
    )


def load_shadow_comparisons(root: Path = config.ROOT) -> list[ShadowComparison]:
    path = root / "shadow" / "cases.yaml"
    data = load_mapping(path)
    comparisons: list[ShadowComparison] = []
    for case in data["cases"]:
        detection_id = str(case["detection_id"])
        policy = ShadowPolicy(**case.get("policy", {}))
        comparisons.append(
            compare_shadow(
                _version(case["incumbent"], detection_id),
                _version(case["candidate"], detection_id),
                frozenset(tuple(item) for item in case["ground_truth"]),
                policy,
            )
        )
    return comparisons


def compare_shadow(
    incumbent: DetectorVersion,
    candidate: DetectorVersion,
    ground_truth: frozenset[FindingKey],
    policy: ShadowPolicy = ShadowPolicy(),
) -> ShadowComparison:
    incumbent_tp, incumbent_fp, incumbent_fn = _score(incumbent, ground_truth)
    candidate_tp, candidate_fp, candidate_fn = _score(candidate, ground_truth)
    incumbent_recall = (
        incumbent_tp / (incumbent_tp + incumbent_fn) if incumbent_tp + incumbent_fn else 0.0
    )
    candidate_recall = (
        candidate_tp / (candidate_tp + candidate_fn) if candidate_tp + candidate_fn else 0.0
    )
    reasons: list[str] = []
    decision: Decision = "promote"
    incomparable = policy.require_complete_telemetry and (
        not incumbent.telemetry_complete or not candidate.telemetry_complete
    )
    if incomparable:
        decision = "inconclusive"
        reasons.append("telemetry is incomplete for one or both versions")
    else:
        if candidate_recall < incumbent_recall - policy.max_recall_drop:
            decision = "reject"
            reasons.append("candidate recall regressed beyond policy")
        if candidate_fp > incumbent_fp + policy.max_false_increase:
            decision = "reject"
            reasons.append("candidate false positives exceed policy")
        if candidate.evidence_completeness < policy.min_evidence_completeness:
            decision = "reject"
            reasons.append("candidate evidence completeness is below policy")
        if candidate.attribution_accuracy < policy.min_attribution_accuracy:
            decision = "reject"
            reasons.append("candidate entity attribution accuracy is below policy")
    if decision == "promote":
        if candidate_recall > incumbent_recall or candidate_fp < incumbent_fp:
            reasons.append("candidate is non-inferior and improves at least one outcome")
        elif candidate_recall == incumbent_recall and candidate_fp == incumbent_fp:
            if (
                candidate.evidence_completeness == incumbent.evidence_completeness
                and candidate.attribution_accuracy == incumbent.attribution_accuracy
            ):
                decision = "inconclusive"
                reasons.append("no measurable candidate difference")
            else:
                reasons.append("candidate is non-inferior with comparable outcomes")
    if not reasons:
        reasons.append("candidate is non-inferior under policy")
    return ShadowComparison(
        incumbent=incumbent,
        candidate=candidate,
        true_positives=candidate_tp,
        incumbent_false_positives=incumbent_fp,
        candidate_false_positives=candidate_fp,
        incumbent_misses=incumbent_fn,
        candidate_misses=candidate_fn,
        new_findings=frozenset(candidate.findings - incumbent.findings),
        removed_findings=frozenset(incumbent.findings - candidate.findings),
        decision=decision,
        reasons=tuple(reasons),
    )


def render_shadow_report(comparisons: list[ShadowComparison]) -> str:
    lines = [
        "# Shadow Comparison",
        "",
        "Generated by `edl shadow compare`. Do not edit by hand.",
        "",
        "| Detector | Incumbent | Candidate | Decision | Candidate TP/FP/FN | Reasons |",
        "|---|---|---|---|---|---|",
    ]
    for item in comparisons:
        lines.append(
            f"| `{item.candidate.detection_id}` | {item.incumbent.version} | "
            f"{item.candidate.version} | {item.decision} | "
            f"{item.true_positives}/{item.candidate_false_positives}/{item.candidate_misses} | "
            f"{'; '.join(item.reasons)} |"
        )
    lines.extend(
        [
            "",
            "Shadow execution is non-destructive. A recommendation is not an activation.",
            "",
        ]
    )
    return "\n".join(lines)
