"""Release manifest, verification, deploy, rollback, and changelog."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .artifacts import discover_artifacts
from .automation import load_playbooks
from .campaigns import load_campaigns
from .errors import ValidationError
from .hunts import load_hunts
from .loader import load_json, load_mapping
from .telemetry import load_sources
from .utils import sha256_file

VERSION = "1.0.0"
ARTIFACTS = (
    "README.md",
    "RELEASE_NOTES.md",
    "CHANGELOG.md",
    "docs/reviewer-guide.md",
    "docs/evidence-index.md",
    "docs/threat-model.md",
    "docs/backend-conformance.md",
    "reports/detection-metrics.md",
    "reports/campaign-coverage.md",
    "reports/backend-conformance.md",
    "reports/backtest.md",
    "reports/cost-model.md",
    "reports/drift-results.md",
    "reports/hunt-results.md",
    "docs/telemetry-matrix.md",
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
    detections = 0
    investigations = 0
    for ref in discover_artifacts(root):
        meta = load_mapping(ref.meta_path)
        if ref.kind == "detection":
            if "_template" in ref.path.parts or meta.get("status") == "retired":
                continue
            detections += 1
        else:
            if "_template" in ref.path.parts:
                continue
            investigations += 1
    return {
        "sources": len(load_sources(root)),
        "detections": detections,
        "investigations": investigations,
        "campaigns": len(load_campaigns(root)),
        "hunts": len(load_hunts(root)),
        "playbooks": len(load_playbooks(root)),
    }


def build_manifest(root: Path = config.ROOT) -> dict[str, Any]:
    current = counts(root)
    artifacts = []
    for relative in ARTIFACTS:
        path = root / relative
        if path.is_file():
            artifacts.append({"path": relative, "sha256": sha256_file(path)})
    return {
        "version": VERSION,
        "commit": _commit(root),
        **current,
        "gates": list(GATES),
        "artifacts": artifacts,
        "deploy": [
            "verify the manifest and artifact hashes",
            "apply OpenSearch templates and index policies",
            "publish detection packages and backend queries",
            "enable replay-shadow evaluation",
            "promote approved detections",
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
    for artifact in data.get("artifacts", []):
        relative = str(artifact.get("path", ""))
        target = root / relative
        if not target.is_file():
            errors.append(f"artifact missing: {relative}")
        elif sha256_file(target) != artifact.get("sha256"):
            errors.append(f"artifact hash mismatch: {relative}")
    return errors


def deploy(path: Path, root: Path = config.ROOT, *, dry_run: bool = True) -> dict[str, Any]:
    errors = verify_manifest(path, root)
    if errors:
        raise ValidationError("; ".join(errors))
    manifest = load_json(path)
    payload = {
        "version": manifest.get("version"),
        "commit": manifest.get("commit"),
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
        "commit": manifest.get("commit"),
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
            ["git", "log", "--oneline", "-50"],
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
