"""Release manifest, verification, deploy, rollback, and changelog."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import __version__, config
from .artifacts import discover_artifacts
from .automation import load_playbooks
from .campaigns import load_campaigns
from .errors import ValidationError
from .hunts import load_hunts
from .inventory import load_inventory
from .loader import load_json
from .provenance import (
    REQUIRED_GATES,
    evidence_dir,
    source_tree_digest,
    verify_evidence,
)
from .provenance import (
    sha256_file as provenance_sha256,
)
from .telemetry import load_sources
from .utils import sha256_file

VERSION = __version__
ARTIFACTS = (
    "README.md",
    "RELEASE_NOTES.md",
    "CHANGELOG.md",
    "docs/reviewer-guide.md",
    "docs/evidence-index.md",
    "docs/threat-model.md",
    "docs/quality.md",
    "docs/lifecycle.md",
    "reports/detection-metrics.md",
    "reports/campaign-coverage.md",
    "reports/backend-conformance.md",
    "reports/correlation-conformance.md",
    "reports/backtest.md",
    "reports/cost-model.md",
    "reports/resource-economics.md",
    "reports/drift-results.md",
    "reports/hunt-results.md",
    "reports/detection-scorecards.md",
    "reports/detection-debt.md",
    "reports/repository-status.md",
    "reports/translation-report.md",
    "reports/correlation-audit.md",
    "reports/campaign-execution.md",
    "reports/counterfactual-results.md",
    "reports/agent-authority-assessment.md",
    "reports/agent-authority-evaluation.md",
    "reports/agent-authority-findings.md",
    "reports/oauth-authority-lineage.md",
    "reports/workload-smoke.md",
    "reports/workload-functional.md",
    "reports/streaming-smoke.md",
    "reports/streaming-functional.md",
    "reports/detection-health.md",
    "reports/shadow-comparison.md",
    "reports/activation-state.md",
    "docs/operational-assurance.md",
    "docs/automation.md",
    "docs/agent-authority.md",
    "docs/adr/0006-agent-authority.md",
    "lab/datasets/corpus.yaml",
    "docs/campaigns.md",
    "docs/quality.md",
    "docs/telemetry-matrix.md",
    "docs/non-goals.md",
)
GATES = (
    "make check",
    "make test-opensearch",
    "make test-lab",
    "100 percent statement coverage",
    "edl validate --strict",
    "telemetry matrix freshness",
    "metrics report freshness",
    "campaign and hunt cross-reference checks",
    "translation validation",
    "lifecycle metadata validation",
    "expired exception check",
    "documentation link and style check",
    "no secrets or production data",
)


def _commit(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(root),
            text=True,
            capture_output=True,
            check=True,
        )
        return result.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def counts(root: Path = config.ROOT) -> dict[str, int]:
    inventory = load_inventory(root)
    investigations = 0
    for ref in discover_artifacts(root):
        if ref.kind != "investigation" or "_template" in ref.path.parts:
            continue
        investigations += 1
    return {
        "sources": len(load_sources(root)),
        "detections": len(inventory.active),
        "investigations": investigations,
        "campaigns": len(load_campaigns(root)),
        "hunts": len(load_hunts(root)),
        "playbooks": len(load_playbooks(root)),
    }


def build_manifest(
    root: Path = config.ROOT,
    *,
    evidence_path: Path | None = None,
) -> dict[str, Any]:
    current = counts(root)
    candidate_evidence = evidence_path or (evidence_dir(root) / "evidence.json")
    evidence_errors = verify_evidence(candidate_evidence, root)
    if evidence_errors:
        raise ValidationError("; ".join(evidence_errors))
    evidence = load_json(candidate_evidence)
    if not isinstance(evidence, dict):
        raise ValidationError(f"{candidate_evidence}: evidence must be an object")
    artifacts = []
    missing: list[str] = []
    for relative in ARTIFACTS:
        path = root / relative
        if not path.is_file():
            missing.append(relative)
            continue
        artifacts.append({"path": relative, "sha256": sha256_file(path)})
    if missing:
        raise ValidationError(f"Required release artifacts are missing: {', '.join(missing)}")
    return {
        "version": VERSION,
        "source_revision": f"v{VERSION}",
        "source_tree_digest": source_tree_digest(root),
        "evidence": {
            "path": candidate_evidence.relative_to(root).as_posix(),
            "sha256": provenance_sha256(candidate_evidence),
        },
        **current,
        "gates": evidence.get("gates", []),
        "artifacts": artifacts,
        "deploy": [
            "verify the manifest, source-tree digest, and evidence bundle",
            "apply OpenSearch templates and index policies",
            "publish detection packages and backend queries",
            "enable replay-shadow evaluation",
            "promote evidence-eligible detections",
        ],
        "rollback": [
            "disable the current release manifest",
            "restore the previous detection package set",
            "restore the previous index templates",
            "verify replay and alerting health",
        ],
    }


def write_manifest(path: Path, root: Path = config.ROOT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(build_manifest(root), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return path


def verify_manifest(path: Path, root: Path = config.ROOT) -> list[str]:
    if not path.is_file():
        return [f"manifest not found: {path}"]
    try:
        data = load_json(path)
    except ValidationError as exc:
        return [str(exc)]
    schema = load_json(config.SCHEMAS_DIR / "release.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [error.message for error in validator.iter_errors(data)]
    current = counts(root)
    for key, value in current.items():
        if data.get(key) != value:
            errors.append(f"{key}: manifest={data.get(key)} current={value}")
    if data.get("source_tree_digest") != source_tree_digest(root):
        errors.append("source tree digest does not match the current source")
    evidence = data.get("evidence")
    if not isinstance(evidence, dict):
        errors.append("evidence identity is missing")
    else:
        evidence_path = root / str(evidence.get("path", ""))
        if not evidence_path.is_file():
            errors.append(f"evidence bundle missing: {evidence.get('path')}")
        else:
            if provenance_sha256(evidence_path) != evidence.get("sha256"):
                errors.append("evidence bundle hash mismatch")
            errors.extend(verify_evidence(evidence_path, root))
    declared = {str(item.get("path")): item.get("sha256") for item in data.get("artifacts", [])}
    missing = [relative for relative in ARTIFACTS if relative not in declared]
    if missing:
        errors.append(f"required artifacts missing from manifest: {', '.join(missing)}")
    for relative, digest in declared.items():
        target = root / relative
        if not target.is_file():
            errors.append(f"artifact missing: {relative}")
        elif sha256_file(target) != digest:
            errors.append(f"artifact hash mismatch: {relative}")
    records = {
        str(item.get("name")): item for item in data.get("gates", []) if isinstance(item, dict)
    }
    for name in REQUIRED_GATES:
        record = records.get(name)
        if record is None:
            errors.append(f"required gate missing: {name}")
        elif record.get("status") != "passed":
            errors.append(f"required gate did not pass: {name}")
    return errors


def deploy(path: Path, root: Path = config.ROOT, *, dry_run: bool = True) -> dict[str, Any]:
    errors = verify_manifest(path, root)
    if errors:
        raise ValidationError("; ".join(errors))
    manifest = load_json(path)
    payload = {
        "version": manifest.get("version"),
        "source_revision": manifest.get("source_revision"),
        "source_tree_digest": manifest.get("source_tree_digest"),
        "evidence": manifest.get("evidence"),
        "dry_run": dry_run,
        "status": "simulated",
        "steps": [
            {"step": step, "status": "planned" if dry_run else "simulated_applied"}
            for step in manifest.get("deploy", [])
        ],
        "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    target = root / "reports" / "release-deploy.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def rollback(path: Path, root: Path = config.ROOT) -> dict[str, Any]:
    manifest = load_json(path)
    payload = {
        "version": manifest.get("version"),
        "source_revision": manifest.get("source_revision"),
        "source_tree_digest": manifest.get("source_tree_digest"),
        "evidence": manifest.get("evidence"),
        "status": "simulated_rolled_back",
        "steps": [
            {"step": step, "status": "simulated_rolled_back"}
            for step in manifest.get("rollback", [])
        ],
        "at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    target = root / "reports" / "release-rollback.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def write_changelog(path: Path, root: Path = config.ROOT) -> Path:
    try:
        result = subprocess.run(
            ["git", "log", "v1.0.1..HEAD", "--oneline"],
            cwd=str(root),
            text=True,
            capture_output=True,
            check=True,
        )
        commits = result.stdout.strip().splitlines()
    except (OSError, subprocess.CalledProcessError):
        commits = []
    lines = [
        "# Changelog",
        "",
        "Generated by `edl release changelog`. Do not edit by hand.",
        "",
        f"## {VERSION}",
        "",
    ]
    lines.extend(f"- {commit}" for commit in commits)
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
