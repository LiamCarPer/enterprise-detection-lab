"""Source snapshot identity, gate records, and detached release evidence."""

from __future__ import annotations

import hashlib
import json
import platform
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, config
from .errors import ValidationError
from .loader import load_json

SOURCE_PATHS = (
    "src",
    "schemas",
    "config",
    "telemetry",
    "detections",
    "investigations",
    "campaigns",
    "authority",
    "counterfactuals",
    "hunts",
    "playbooks",
    "lab/keys",
    "lab/bootstrap",
    "lab/datasets",
    "tests",
    "docs",
    "compose.yaml",
    "Makefile",
    "pyproject.toml",
    "uv.lock",
    "README.md",
    "RELEASE_NOTES.md",
    "CHANGELOG.md",
)
EXCLUDED_SOURCE_PARTS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})
REQUIRED_GATES = (
    "make-check",
    "test-opensearch",
    "validate-strict",
    "docs-check",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for relative in SOURCE_PATHS:
        path = root / relative
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if not candidate.is_file():
                    continue
                if EXCLUDED_SOURCE_PARTS.intersection(candidate.parts):
                    continue
                files.append(candidate)
    return sorted(files)


def source_tree_digest(root: Path = config.ROOT) -> str:
    """Return a deterministic digest over implementation, contracts, fixtures, and docs."""
    material = [
        {
            "path": path.relative_to(root).as_posix(),
            "sha256": sha256_file(path),
        }
        for path in _source_files(root)
    ]
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(encoded)


def _digest_group(root: Path, relative: str, pattern: str = "*") -> str:
    base = root / relative
    material: list[dict[str, str]] = []
    if base.is_dir():
        for path in sorted(base.rglob(pattern)):
            if path.is_file() and not EXCLUDED_SOURCE_PARTS.intersection(path.parts):
                material.append(
                    {
                        "path": path.relative_to(root).as_posix(),
                        "sha256": sha256_file(path),
                    }
                )
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(encoded)


def artifact_digests(root: Path = config.ROOT) -> dict[str, str]:
    """Return grouped digests that bind evidence to implementation inputs."""
    digests = {
        "source_modules": _digest_group(root, "src/edl", "*.py"),
        "schemas": _digest_group(root, "schemas", "*.json"),
        "telemetry_contracts": _digest_group(root, "telemetry/sources", "*.yaml"),
        "config": _digest_group(root, "config", "*.yaml"),
        "detection_packages": _digest_group(root, "detections", "*"),
        "investigations": _digest_group(root, "investigations", "*"),
        "campaigns": _digest_group(root, "campaigns", "*.yaml"),
        "campaign_instances": _digest_group(root, "campaigns/instances", "*.yaml"),
        "authority_scenarios": _digest_group(root, "authority/scenarios", "*.yaml"),
        "counterfactuals": _digest_group(root, "counterfactuals", "*.yaml"),
        "hunts": _digest_group(root, "hunts", "*"),
        "playbooks": _digest_group(root, "playbooks", "*.yaml"),
        "approval_keys": _digest_group(root, "lab/keys", "*"),
        "fixtures": _digest_group(root, "detections", "*.json"),
        "holdout": _digest_group(root, "lab/datasets/synthetic/holdout", "*.json"),
        "datasets_manifest": sha256_file(root / "lab/datasets/manifest.yaml"),
        "opensearch_templates": _digest_group(root, "lab/bootstrap/opensearch", "*.json"),
        "dependency_lock": sha256_file(root / "uv.lock"),
        "compose": sha256_file(root / "compose.yaml"),
        "ci_workflows": _digest_group(root, ".github/workflows", "*.yml"),
    }
    if (root / "lab/datasets/corpus.yaml").is_file():
        digests["corpus_manifest"] = sha256_file(root / "lab/datasets/corpus.yaml")
    return digests


def environment_identity(root: Path = config.ROOT) -> dict[str, Any]:
    versions: dict[str, Any] = {}
    lock = root / "lab/versions.lock"
    if lock.is_file():
        versions["lab_versions_lock_sha256"] = sha256_file(lock)
    return {
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "platform": platform.platform(),
        "edl_version": __version__,
        "lab": versions,
    }


@dataclass(frozen=True)
class GateRecord:
    name: str
    command: str
    status: str
    exit_code: int
    started_at: str
    finished_at: str
    duration_seconds: float
    stdout_sha256: str
    stderr_sha256: str
    log_path: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "command": self.command,
            "status": self.status,
            "exit_code": self.exit_code,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": self.duration_seconds,
            "stdout_sha256": self.stdout_sha256,
            "stderr_sha256": self.stderr_sha256,
            "log_path": self.log_path,
        }


def gate_dir(root: Path = config.ROOT) -> Path:
    return root / "reports" / "gates"


def gate_path(root: Path, name: str) -> Path:
    return gate_dir(root) / f"{name}.json"


def run_gate(
    name: str,
    command: str,
    *,
    root: Path = config.ROOT,
) -> GateRecord:
    """Execute one gate and record the actual result."""
    started = datetime.now(UTC)
    started_monotonic = time.perf_counter()
    tokens = shlex.split(command)
    env = dict(__import__("os").environ)
    while tokens and "=" in tokens[0] and not tokens[0].startswith("-"):
        env_name, value = tokens.pop(0).split("=", 1)
        if not env_name.isidentifier():
            break
        env[env_name] = value
    process = subprocess.run(
        tokens,
        cwd=str(root),
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )
    finished = datetime.now(UTC)
    duration = round(time.perf_counter() - started_monotonic, 3)
    directory = gate_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    log_path = directory / f"{name}.log"
    log_path.write_text(
        (process.stdout or "") + ("\n--- stderr ---\n" + process.stderr if process.stderr else ""),
        encoding="utf-8",
    )
    record = GateRecord(
        name=name,
        command=command,
        status="passed" if process.returncode == 0 else "failed",
        exit_code=process.returncode,
        started_at=started.isoformat().replace("+00:00", "Z"),
        finished_at=finished.isoformat().replace("+00:00", "Z"),
        duration_seconds=duration,
        stdout_sha256=_sha256_bytes((process.stdout or "").encode("utf-8")),
        stderr_sha256=_sha256_bytes((process.stderr or "").encode("utf-8")),
        log_path=log_path.relative_to(root).as_posix(),
    )
    gate_path(root, name).write_text(
        json.dumps(record.as_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return record


def load_gate_records(root: Path = config.ROOT) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    directory = gate_dir(root)
    if directory.is_dir():
        for path in sorted(directory.glob("*.json")):
            data = load_json(path)
            if isinstance(data, dict):
                records.append(data)
    return records


def build_evidence(
    root: Path = config.ROOT,
    *,
    required_gates: tuple[str, ...] = REQUIRED_GATES,
) -> dict[str, Any]:
    records = {str(record.get("name")): record for record in load_gate_records(root)}
    missing = [name for name in required_gates if name not in records]
    failed = [
        name
        for name in required_gates
        if name in records and records[name].get("status") != "passed"
    ]
    if missing:
        raise ValidationError(f"Missing gate records: {', '.join(missing)}")
    if failed:
        raise ValidationError(f"Failed gate records: {', '.join(failed)}")
    evidence = {
        "schema_version": "1",
        "version": __version__,
        "source_tree_digest": source_tree_digest(root),
        "artifacts": artifact_digests(root),
        "environment": environment_identity(root),
        "gates": [records[name] for name in required_gates],
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    }
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode("utf-8")
    evidence["bundle_digest"] = _sha256_bytes(canonical)
    return evidence


def evidence_dir(root: Path = config.ROOT) -> Path:
    return root / "release" / "evidence" / __version__


def write_evidence(root: Path = config.ROOT) -> tuple[Path, str]:
    evidence = build_evidence(root)
    directory = evidence_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "evidence.json"
    path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path, sha256_file(path)


def verify_evidence(path: Path, root: Path = config.ROOT) -> list[str]:
    errors: list[str] = []
    if not path.is_file():
        return [f"evidence not found: {path}"]
    try:
        data = load_json(path)
    except ValidationError as exc:
        return [str(exc)]
    if not isinstance(data, dict):
        return ["evidence must be an object"]
    if data.get("source_tree_digest") != source_tree_digest(root):
        errors.append("source tree digest does not match the current source")
    artifacts = artifact_digests(root)
    if data.get("artifacts") != artifacts:
        errors.append("artifact digests do not match the current source")
    if data.get("environment") != environment_identity(root):
        errors.append("environment identity does not match the current environment")
    bundle = dict(data)
    digest = bundle.pop("bundle_digest", None)
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if digest != _sha256_bytes(canonical):
        errors.append("evidence bundle digest does not match its contents")
    records = {
        str(record.get("name")): record
        for record in data.get("gates", [])
        if isinstance(record, dict)
    }
    for name in REQUIRED_GATES:
        record = records.get(name)
        if record is None:
            errors.append(f"required gate record missing: {name}")
        elif record.get("status") != "passed":
            errors.append(f"required gate did not pass: {name}")
    return errors
