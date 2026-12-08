"""Recorded execution evidence for fixture, holdout, mutation, and drift checks."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, config
from .drift import evaluate_drift
from .evaluation import corpus_digest
from .holdout import holdout_path, run_holdout
from .inventory import load_inventory
from .loader import load_json, load_mapping
from .mutations import run_mutations

DRIFT_CLASSES = 5


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _write(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def evidence_path(root: Path, detection_id: str, kind: str) -> Path:
    return root / "reports" / "evidence" / detection_id / f"{kind}.json"


def _metrics_corpus(root: Path, detection_id: str) -> str:
    inventory = load_inventory(root)
    record = inventory.by_id[detection_id]
    return corpus_digest(record.path)


def write_holdout_evidence(root: Path, detection_id: str) -> Path:
    corpus_sha = _metrics_corpus(root, detection_id)
    path = evidence_path(root, detection_id, "holdout")
    if not holdout_path(detection_id, root).is_file():
        payload = {
            "detection_id": detection_id,
            "kind": "holdout",
            "status": "not_executed",
            "executed_cases": 0,
            "applicable_cases": 0,
            "corpus_sha256": corpus_sha,
            "evaluator_version": __version__,
            "evaluated_at": _now(),
            "detail": "No holdout corpus is present for this detection.",
        }
        return _write(path, payload)
    result = run_holdout(detection_id, root=root)
    holdout_sha = hashlib.sha256(holdout_path(detection_id, root).read_bytes()).hexdigest()
    status = "passed" if result.passed else "failed"
    payload = {
        "detection_id": detection_id,
        "kind": "holdout",
        "status": status,
        "executed_cases": result.sample_size,
        "applicable_cases": result.sample_size,
        "corpus_sha256": corpus_sha,
        "holdout_sha256": holdout_sha,
        "evaluator_version": __version__,
        "evaluated_at": _now(),
        "confusion": result.to_dict(),
        "detail": f"holdout FN={result.false_negatives} FP={result.false_positives}",
    }
    return _write(path, payload)


def write_mutation_evidence(root: Path, detection_id: str) -> Path:
    corpus_sha = _metrics_corpus(root, detection_id)
    results = run_mutations(detection_id, root=root)
    applicable = [result for result in results if result.applicable]
    if not applicable:
        status = "not_applicable"
        detail = "No applicable mutation cases."
    elif all(result.passed for result in applicable):
        status = "passed"
        detail = f"{len(applicable)} applicable mutation cases passed."
    else:
        status = "failed"
        failed = [result.mutation for result in applicable if not result.passed]
        detail = f"Failed mutations: {', '.join(failed)}"
    payload = {
        "detection_id": detection_id,
        "kind": "mutation",
        "status": status,
        "executed_cases": len(applicable),
        "applicable_cases": len(applicable),
        "corpus_sha256": corpus_sha,
        "evaluator_version": __version__,
        "evaluated_at": _now(),
        "cases": [
            {
                **result.__dict__,
                "status": result.status,
                "class": result.mutation_class,
                "executed": result.executed,
            }
            for result in results
        ],
        "detail": detail,
    }
    return _write(evidence_path(root, detection_id, "mutation"), payload)


def write_drift_evidence(root: Path, detection_id: str) -> Path:
    record = load_inventory(root).by_id[detection_id]
    meta = load_mapping(record.path / "meta.yaml")
    telemetry = meta.get("telemetry", [])
    sources = sorted(
        {
            str(item["source"])
            for item in telemetry
            if isinstance(item, dict) and isinstance(item.get("source"), str)
        }
    )
    source_results: list[dict[str, Any]] = []
    applicable = 0
    detected = 0
    for source_id in sources:
        for result in evaluate_drift(root, source_id=source_id):
            source_results.append(result.__dict__)
            if result.applicable:
                applicable += 1
                detected += int(result.detected)
    if not sources or applicable == 0:
        status = "not_applicable"
        detail = "No applicable drift classes are declared for this source set."
    elif detected == applicable:
        status = "passed"
        detail = f"All {applicable} applicable drift cases detected for {', '.join(sources)}."
    else:
        status = "failed"
        detail = (
            f"{detected}/{applicable} applicable drift cases detected for {', '.join(sources)}."
        )
    payload = {
        "detection_id": detection_id,
        "kind": "drift",
        "status": status,
        "executed_cases": applicable,
        "applicable_cases": applicable,
        "corpus_sha256": "",
        "evaluator_version": __version__,
        "evaluated_at": _now(),
        "results": source_results,
        "detail": detail,
    }
    return _write(evidence_path(root, detection_id, "drift"), payload)


def sync_metrics_from_evidence(root: Path, detection_id: str) -> Path:
    record = load_inventory(root).by_id[detection_id]
    metrics_path = record.path / "metrics.json"
    metrics = load_json(metrics_path)
    if not isinstance(metrics, dict):
        raise ValueError(f"{metrics_path}: metrics must be an object")
    for kind, key in (("holdout", "holdout_size"), ("mutation", "mutation_cases")):
        path = evidence_path(root, detection_id, kind)
        value = 0
        if path.is_file():
            data = load_json(path)
            if isinstance(data, dict) and data.get("status") in {"passed", "failed"}:
                value = int(data.get("executed_cases", 0))
        metrics[key] = value
    drift_path = evidence_path(root, detection_id, "drift")
    drift_status = "unknown"
    if drift_path.is_file():
        data = load_json(drift_path)
        if isinstance(data, dict):
            drift_status = {
                "passed": "clean",
                "failed": "drifted",
            }.get(str(data.get("status")), "unknown")
    metrics["drift_status"] = drift_status
    metrics["lifecycle_state"] = record.promotion_state
    metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics_path


def write_all_evidence(
    root: Path = config.ROOT,
    *,
    detection_ids: list[str] | None = None,
    include_holdout: bool = True,
    include_mutation: bool = True,
    include_drift: bool = True,
) -> list[Path]:
    inventory = load_inventory(root)
    ids = detection_ids or [record.id for record in inventory.active]
    written: list[Path] = []
    for detection_id in ids:
        if include_holdout:
            written.append(write_holdout_evidence(root, detection_id))
        if include_mutation:
            written.append(write_mutation_evidence(root, detection_id))
        if include_drift:
            written.append(write_drift_evidence(root, detection_id))
        written.append(sync_metrics_from_evidence(root, detection_id))
    return written
