"""Approval-gated simulated response playbooks."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .errors import AutomationError
from .loader import load_json, load_mapping


@dataclass(frozen=True)
class PlaybookAction:
    id: str
    type: str
    description: str
    destructive: bool
    verification: str
    rollback: str


@dataclass(frozen=True)
class Playbook:
    id: str
    name: str
    description: str
    approval_role: str
    token_ttl_seconds: int
    actions: tuple[PlaybookAction, ...]
    path: Path


def discover_playbooks(root: Path = config.ROOT) -> list[Path]:
    directory = root / "playbooks"
    if not directory.exists():
        return []
    return sorted(directory.glob("*.yaml"))


def load_playbooks(root: Path = config.ROOT) -> list[Playbook]:
    schema = load_json(config.SCHEMAS_DIR / "playbook.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    playbooks: list[Playbook] = []
    for path in discover_playbooks(root):
        data = load_mapping(path)
        errors = sorted(
            validator.iter_errors(data), key=lambda error: tuple(str(p) for p in error.path)
        )
        if errors:
            details = "; ".join(error.message for error in errors[:3])
            raise AutomationError(f"{path}: {details}")
        approval = data["approval"]
        actions = tuple(
            PlaybookAction(
                id=str(item["id"]),
                type=str(item["type"]),
                description=str(item["description"]),
                destructive=bool(item["destructive"]),
                verification=str(item["verification"]),
                rollback=str(item["rollback"]),
            )
            for item in data["actions"]
        )
        playbooks.append(
            Playbook(
                id=str(data["id"]),
                name=str(data["name"]),
                description=str(data["description"]),
                approval_role=str(approval["role"]),
                token_ttl_seconds=int(approval["token_ttl_seconds"]),
                actions=actions,
                path=path,
            )
        )
    return playbooks


def issue_approval(
    playbook: Playbook,
    *,
    approved_by: str,
    role: str,
    now: datetime | None = None,
    ttl_seconds: int | None = None,
) -> dict[str, Any]:
    """Issue a scoped, expiring approval token for one playbook run."""
    if role != playbook.approval_role:
        raise AutomationError(
            f"role {role!r} is not authorized for {playbook.id}; "
            f"expected {playbook.approval_role!r}"
        )
    issued = (now or datetime.now(UTC)).astimezone(UTC)
    ttl = ttl_seconds or playbook.token_ttl_seconds
    if ttl < 60 or ttl > 86400:
        raise AutomationError("approval token TTL must be between 60 and 86400 seconds")
    return {
        "playbook_id": playbook.id,
        "approved_by": approved_by,
        "role": role,
        "issued_at": issued.isoformat().replace("+00:00", "Z"),
        "expires_at": (issued + timedelta(seconds=ttl)).isoformat().replace("+00:00", "Z"),
        "nonce": uuid.uuid4().hex,
    }


def _check_token(playbook: Playbook, token: dict[str, Any], now: datetime) -> None:
    if token.get("playbook_id") != playbook.id:
        raise AutomationError("approval token is for a different playbook")
    if token.get("role") != playbook.approval_role:
        raise AutomationError("approval token role does not match the playbook")
    if not token.get("approved_by"):
        raise AutomationError("approval token has no approver")
    try:
        expires = datetime.fromisoformat(str(token["expires_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError) as exc:
        raise AutomationError("approval token has no valid expiry") from exc
    if expires <= now:
        raise AutomationError("approval token has expired")
    if not token.get("nonce"):
        raise AutomationError("approval token has no nonce")


def _audit(state_dir: Path, payload: dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    with (state_dir / "audit.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\n")


def execute_playbook(
    playbook: Playbook,
    token: dict[str, Any],
    *,
    dry_run: bool = True,
    state_dir: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Execute a simulated playbook after approval. Never performs real changes."""
    current = (now or datetime.now(UTC)).astimezone(UTC)
    _check_token(playbook, token, current)
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    run_id = f"{playbook.id}-{token['nonce']}"
    run_path = directory / f"{run_id}.json"
    if run_path.exists():
        return json.loads(run_path.read_text(encoding="utf-8"))

    actions = [
        {
            "id": action.id,
            "type": action.type,
            "description": action.description,
            "destructive": action.destructive,
            "status": "planned" if dry_run else "simulated_applied",
            "verification": action.verification,
            "rollback": action.rollback,
        }
        for action in playbook.actions
    ]
    run = {
        "run_id": run_id,
        "playbook_id": playbook.id,
        "approved_by": token["approved_by"],
        "role": token["role"],
        "dry_run": dry_run,
        "started_at": current.isoformat().replace("+00:00", "Z"),
        "status": "simulated",
        "actions": actions,
        "verification": "simulated",
        "rollback_available": True,
    }
    directory.mkdir(parents=True, exist_ok=True)
    run_path.write_text(json.dumps(run, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _audit(
        directory,
        {
            "event": "playbook.run",
            "run_id": run_id,
            "playbook_id": playbook.id,
            "approved_by": token["approved_by"],
            "dry_run": dry_run,
            "at": current.isoformat().replace("+00:00", "Z"),
        },
    )
    return run


def rollback_playbook(
    run_id: str,
    *,
    state_dir: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Simulate rollback of a completed playbook run."""
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    run_path = directory / f"{run_id}.json"
    if not run_path.exists():
        raise AutomationError(f"unknown playbook run: {run_id}")
    run = json.loads(run_path.read_text(encoding="utf-8"))
    current = (now or datetime.now(UTC)).astimezone(UTC)
    for action in run["actions"]:
        action["status"] = "simulated_rolled_back"
    run["status"] = "simulated_rolled_back"
    run["rolled_back_at"] = current.isoformat().replace("+00:00", "Z")
    run_path.write_text(json.dumps(run, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _audit(
        directory,
        {
            "event": "playbook.rollback",
            "run_id": run_id,
            "playbook_id": run.get("playbook_id"),
            "at": current.isoformat().replace("+00:00", "Z"),
        },
    )
    return run


def run_path(run_id: str, state_dir: Path | None = None) -> Path:
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    return directory / f"{run_id}.json"
