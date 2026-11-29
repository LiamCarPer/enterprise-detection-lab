"""Adversary campaign loading, coverage math, and ATT&CK Navigator output."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .artifacts import discover_artifacts
from .errors import ValidationError
from .loader import load_json, load_mapping
from .metrics import load_detection_metrics


@dataclass(frozen=True)
class CampaignStep:
    id: str
    technique: str
    description: str
    expected_detections: tuple[str, ...]
    evidence: tuple[str, ...]
    gap_reason: str | None = None


@dataclass(frozen=True)
class Campaign:
    id: str
    name: str
    description: str
    steps: tuple[CampaignStep, ...]
    path: Path


@dataclass(frozen=True)
class StepCoverage:
    campaign_id: str
    step_id: str
    technique: str
    description: str
    expected_detections: tuple[str, ...]
    observed_detections: tuple[str, ...]
    strict: bool
    lenient: bool
    gap_reason: str | None


@dataclass(frozen=True)
class CampaignCoverage:
    campaign_id: str
    name: str
    steps: tuple[StepCoverage, ...]

    @property
    def strict_detected(self) -> int:
        return sum(step.strict for step in self.steps)

    @property
    def lenient_detected(self) -> int:
        return sum(step.lenient for step in self.steps)

    @property
    def strict_rate(self) -> float:
        return self.strict_detected / len(self.steps) if self.steps else 0.0

    @property
    def lenient_rate(self) -> float:
        return self.lenient_detected / len(self.steps) if self.steps else 0.0


def discover_campaigns(root: Path = config.ROOT) -> list[Path]:
    """Return campaign YAML files."""
    directory = root / "campaigns"
    if not directory.exists():
        return []
    return sorted(directory.glob("*.yaml"))


def load_campaigns(root: Path = config.ROOT) -> list[Campaign]:
    """Load and schema-validate all campaigns."""
    schema = load_json(config.SCHEMAS_DIR / "campaign.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    campaigns: list[Campaign] = []
    for path in discover_campaigns(root):
        data = load_mapping(path)
        errors = sorted(
            validator.iter_errors(data), key=lambda error: tuple(str(p) for p in error.path)
        )
        if errors:
            details = "; ".join(error.message for error in errors[:3])
            raise ValidationError(f"{path}: {details}")
        steps: list[CampaignStep] = []
        for item in data["steps"]:
            steps.append(
                CampaignStep(
                    id=str(item["id"]),
                    technique=str(item["technique"]),
                    description=str(item["description"]),
                    expected_detections=tuple(str(value) for value in item["expected_detections"]),
                    evidence=tuple(str(value) for value in item.get("evidence", [])),
                    gap_reason=(str(item["gap_reason"]) if "gap_reason" in item else None),
                )
            )
        campaigns.append(
            Campaign(
                id=str(data["id"]),
                name=str(data["name"]),
                description=str(data["description"]),
                steps=tuple(steps),
                path=path,
            )
        )
    return campaigns


def validate_campaigns(
    campaigns: list[Campaign],
    detection_ids: set[str],
    investigation_ids: set[str],
    evidence_ids: dict[str, set[str]] | None = None,
) -> list[str]:
    """Return cross-reference errors for campaigns."""
    errors: list[str] = []
    seen: set[str] = set()
    for campaign in campaigns:
        if campaign.id in seen:
            errors.append(f"duplicate campaign id: {campaign.id}")
        seen.add(campaign.id)
        step_ids: set[str] = set()
        for step in campaign.steps:
            if step.id in step_ids:
                errors.append(f"{campaign.id}: duplicate step id {step.id}")
            step_ids.add(step.id)
            for detection_id in step.expected_detections:
                if detection_id not in detection_ids:
                    errors.append(f"{campaign.id}: unknown detection {detection_id}")
            for reference in step.evidence:
                investigation_id = reference.split(":", 1)[0]
                if (
                    investigation_id.startswith("INV-")
                    and investigation_id not in investigation_ids
                ):
                    errors.append(f"{campaign.id}: unknown investigation {investigation_id}")
    return errors


def results_from_metrics(root: Path = config.ROOT) -> dict[str, bool]:
    """Return a pass decision per detection from committed metrics."""
    results: dict[str, bool] = {}
    for metrics in load_detection_metrics(root):
        results[metrics.detection_id] = (
            metrics.precision == 1.0
            and metrics.recall == 1.0
            and metrics.false_positive_rate == 0.0
        )
    return results


def evaluate_campaigns(
    campaigns: list[Campaign],
    results: dict[str, bool],
) -> list[CampaignCoverage]:
    """Compute strict and lenient step coverage."""
    coverage: list[CampaignCoverage] = []
    for campaign in campaigns:
        steps: list[StepCoverage] = []
        for step in campaign.steps:
            observed = tuple(
                detection_id
                for detection_id in step.expected_detections
                if results.get(detection_id, False)
            )
            strict = bool(step.expected_detections) and len(observed) == len(
                step.expected_detections
            )
            lenient = bool(observed)
            steps.append(
                StepCoverage(
                    campaign_id=campaign.id,
                    step_id=step.id,
                    technique=step.technique,
                    description=step.description,
                    expected_detections=step.expected_detections,
                    observed_detections=observed,
                    strict=strict,
                    lenient=lenient,
                    gap_reason=step.gap_reason,
                )
            )
        coverage.append(
            CampaignCoverage(
                campaign_id=campaign.id,
                name=campaign.name,
                steps=tuple(steps),
            )
        )
    return coverage


def render_campaign_report(coverage: list[CampaignCoverage]) -> str:
    """Render a deterministic campaign coverage report."""
    total_steps = sum(len(item.steps) for item in coverage)
    strict = sum(item.strict_detected for item in coverage)
    lenient = sum(item.lenient_detected for item in coverage)
    lines = [
        "# Campaign Coverage",
        "",
        "Generated by `edl campaign report`. Do not edit by hand.",
        "",
        f"- Campaigns: {len(coverage)}",
        f"- Steps: {total_steps}",
        f"- Strict coverage: {strict}/{total_steps} ({strict / total_steps:.0%})"
        if total_steps
        else "- Strict coverage: 0/0",
        f"- Lenient coverage: {lenient}/{total_steps} ({lenient / total_steps:.0%})"
        if total_steps
        else "- Lenient coverage: 0/0",
        "",
        "| Campaign | Step | Technique | Expected detections | Status | Gap reason |",
        "|---|---|---|---|---|---|",
    ]
    for item in coverage:
        for step in item.steps:
            status = "validated" if step.strict else ("partial" if step.lenient else "gap")
            expected = ", ".join(step.expected_detections) or "none"
            lines.append(
                f"| `{item.campaign_id}` | {step.step_id} | {step.technique} | {expected} | "
                f"{status} | {step.gap_reason or ''} |"
            )
    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "Strict coverage requires every expected detection for a step to pass.",
            "Lenient coverage requires at least one. A step with no expected detection is a",
            "documented gap. Coverage is computed from committed fixture metrics in the fast",
            "path and is exercised against OpenSearch in the lab test suite.",
            "",
        ]
    )
    return "\n".join(lines)


def write_campaign_report(path: Path, coverage: list[CampaignCoverage]) -> Path:
    """Write the campaign coverage report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_campaign_report(coverage), encoding="utf-8")
    return path


def _detection_techniques(root: Path) -> dict[str, set[str]]:
    techniques: dict[str, set[str]] = {}
    for ref in discover_artifacts(root):
        if ref.kind != "detection":
            continue
        meta = load_mapping(ref.meta_path)
        detection_id = str(meta.get("id", ""))
        attack = meta.get("attack", [])
        if detection_id and isinstance(attack, list):
            techniques[detection_id] = {str(item) for item in attack}
    return techniques


def attack_navigator_layer(
    campaigns: list[Campaign],
    root: Path = config.ROOT,
) -> dict[str, Any]:
    """Build a three-state ATT&CK Navigator layer."""
    detection_techniques = _detection_techniques(root)
    validated: dict[str, set[str]] = {}
    tested: dict[str, set[str]] = {}
    for detection_id, detection_attack in detection_techniques.items():
        for technique in detection_attack:
            tested.setdefault(technique, set()).add(detection_id)
    results = results_from_metrics(root)
    for campaign in campaigns:
        for step in campaign.steps:
            if step.expected_detections and all(
                results.get(item, False) for item in step.expected_detections
            ):
                validated.setdefault(step.technique, set()).add(campaign.id)
            elif not step.expected_detections:
                tested.setdefault(step.technique, set())
    technique_rows: list[dict[str, Any]] = []
    for technique in sorted(set(tested) | set(validated)):
        if technique in validated:
            score, color, state = 2, "#2e7d32", "emulation-validated"
        elif tested.get(technique):
            score, color, state = 1, "#f9a825", "rule tested"
        else:
            score, color, state = 0, "#9e9e9e", "no rule"
        comment = (
            f"{state}; detections: {', '.join(sorted(tested.get(technique, set()))) or 'none'}"
        )
        if technique in validated:
            comment += f"; campaigns: {', '.join(sorted(validated[technique]))}"
        technique_rows.append(
            {
                "techniqueID": technique,
                "score": score,
                "color": color,
                "comment": comment,
            }
        )
    return {
        "name": "Enterprise Detection Lab Coverage",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Three states: no rule (gray), rule tested (yellow), emulation-validated (green)."
        ),
        "sorting": 3,
        "hideDisabled": False,
        "techniques": technique_rows,
        "gradient": {
            "colors": ["#9e9e9e", "#f9a825", "#2e7d32"],
            "minValue": 0,
            "maxValue": 2,
        },
        "legendItems": [
            {"label": "no rule", "color": "#9e9e9e"},
            {"label": "rule tested", "color": "#f9a825"},
            {"label": "emulation-validated", "color": "#2e7d32"},
        ],
    }


def write_attack_navigator(path: Path, campaigns: list[Campaign], root: Path = config.ROOT) -> Path:
    """Write the ATT&CK Navigator layer."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(attack_navigator_layer(campaigns, root), indent=2) + "\n", encoding="utf-8"
    )
    return path
