"""Authenticated approval-gated simulated response playbooks.

Every action operates only on the bounded synthetic resource registry in
``response_state``. No external system, credential, or network call is represented.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .approval_verifier import verify_approval
from .approvals import (
    DEFAULT_POLICY_VERSION,
    ApprovalClaims,
    ApprovalIssuer,
    load_synthetic_key,
    normalize_target,
)
from .errors import AutomationError, StateConflictError, VerificationError
from .loader import load_json, load_mapping
from .response_state import (
    ACTION_SPECS,
    RESOURCE_TYPES,
    append_audit,
    compensation_state,
    expected_transition,
    load_state_unlocked,
    observe_resource,
    resource_key,
    save_state_unlocked,
    seed_target,
    store_lock,
    verify_compensation,
    verify_transition,
    write_json_atomic,
)

Clock = Callable[[], datetime]
Hook = Callable[[str, dict[str, Any]], None]


@dataclass(frozen=True)
class PlaybookAction:
    id: str
    type: str
    resource_type: str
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
    policy_version: str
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
        actions: list[PlaybookAction] = []
        for item in data["actions"]:
            action_type = str(item["type"])
            resource_type = str(item["resource_type"])
            spec = ACTION_SPECS.get(action_type)
            if spec is None:
                raise AutomationError(f"{path}: unsupported action type {action_type}")
            if spec.resource_type != resource_type:
                raise AutomationError(
                    f"{path}: action {action_type} requires resource_type "
                    f"{spec.resource_type}, not {resource_type}"
                )
            if resource_type not in RESOURCE_TYPES:  # pragma: no cover - schema guarded
                raise AutomationError(f"{path}: unknown resource type {resource_type}")
            actions.append(
                PlaybookAction(
                    id=str(item["id"]),
                    type=action_type,
                    resource_type=resource_type,
                    description=str(item["description"]),
                    destructive=bool(item["destructive"]),
                    verification=str(item["verification"]),
                    rollback=str(item["rollback"]),
                )
            )
        playbooks.append(
            Playbook(
                id=str(data["id"]),
                name=str(data["name"]),
                description=str(data["description"]),
                approval_role=str(approval["role"]),
                token_ttl_seconds=int(approval["token_ttl_seconds"]),
                policy_version=str(approval["policy_version"]),
                actions=tuple(actions),
                path=path,
            )
        )
    return playbooks


def _playbook_action_ids(playbook: Playbook) -> list[str]:
    return [action.id for action in playbook.actions]


def issue_approval(
    playbook: Playbook,
    *,
    incident_id: str,
    target: dict[str, Any],
    approved_by: str,
    role: str,
    actions: Sequence[str] | None = None,
    now: datetime | None = None,
    ttl_seconds: int | None = None,
    approval_id: str | None = None,
    nonce: str | None = None,
    issuer: ApprovalIssuer | None = None,
    root: Path = config.ROOT,
) -> dict[str, Any]:
    """Issue a signed, target-bound, expiring approval for one playbook request."""
    if role != playbook.approval_role:
        raise AutomationError(
            f"role {role!r} is not authorized for {playbook.id}; "
            f"expected {playbook.approval_role!r}"
        )
    requested = list(actions) if actions is not None else _playbook_action_ids(playbook)
    if not requested:
        raise AutomationError("approval requires at least one allowed action")
    known = set(_playbook_action_ids(playbook))
    unknown = sorted(set(requested) - known)
    if unknown:
        raise AutomationError(
            f"approval action is not part of playbook {playbook.id}: {', '.join(unknown)}"
        )
    if len(set(requested)) != len(requested):
        raise AutomationError("approval action set must not contain duplicates")
    active_issuer = issuer or ApprovalIssuer.from_lab(root)
    ttl = ttl_seconds if ttl_seconds is not None else playbook.token_ttl_seconds
    return active_issuer.issue(
        incident_id=incident_id,
        playbook_id=playbook.id,
        target=target,
        actions=requested,
        approved_by=approved_by,
        role=role,
        policy_version=playbook.policy_version,
        ttl_seconds=ttl,
        now=now,
        approval_id=approval_id,
        nonce=nonce,
    )


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _resolve_now(now: datetime | None, clock: Clock | None) -> datetime:
    if clock is not None:
        return clock().astimezone(UTC)
    if now is not None:
        return now.astimezone(UTC)
    return datetime.now(UTC)


def _audit_context(
    run_id: str,
    playbook: Playbook,
    claims: ApprovalClaims,
    target: dict[str, str],
    moment: datetime,
) -> dict[str, Any]:
    return {
        "run_id": run_id,
        "playbook_id": playbook.id,
        "incident_id": claims.incident_id,
        "target": target,
        "approval_id": claims.approval_id,
        "approval_nonce": claims.nonce,
        "approval_key_id": claims.key_id,
        "approver": claims.approver,
        "role": claims.role,
        "policy_version": claims.policy_version,
        "at": _iso(moment),
    }


def _check_binding(
    playbook: Playbook,
    claims: ApprovalClaims,
    *,
    incident_id: str | None,
    target: dict[str, Any] | None,
    actions: Sequence[str] | None,
) -> tuple[dict[str, str], list[PlaybookAction]]:
    if claims.playbook_id != playbook.id:
        raise AutomationError("approval token is for a different playbook")
    if claims.role != playbook.approval_role:
        raise AutomationError("approval token role does not match the playbook")
    if claims.policy_version != playbook.policy_version:
        raise AutomationError("approval token policy version does not match the playbook")
    expected_target = claims.target if target is None else normalize_target(target)
    if claims.target != expected_target:
        raise AutomationError("approval target does not match the requested target")
    if incident_id is not None and claims.incident_id != incident_id:
        raise AutomationError("approval incident does not match the requested incident")
    known_actions = {action.id: action for action in playbook.actions}
    if actions is None:
        requested_ids = _playbook_action_ids(playbook)
    else:
        requested_ids = list(actions)
        if not requested_ids:
            raise AutomationError("at least one action is required")
        unknown = sorted(set(requested_ids) - set(known_actions))
        if unknown:
            raise AutomationError(
                f"requested action is not part of playbook {playbook.id}: {', '.join(unknown)}"
            )
        if len(set(requested_ids)) != len(requested_ids):
            raise AutomationError("requested action list must not contain duplicates")
    if sorted(claims.actions) != sorted(requested_ids):
        raise AutomationError("approval action set does not match the requested actions")
    ordered = [action for action in playbook.actions if action.id in set(requested_ids)]
    return expected_target, ordered


def _action_entry(action: PlaybookAction) -> dict[str, Any]:
    spec = ACTION_SPECS[action.type]
    return {
        "id": action.id,
        "type": action.type,
        "resource_type": action.resource_type,
        "description": action.description,
        "destructive": action.destructive,
        "status": "planned",
        "verified": False,
        "before": None,
        "after": None,
        "expected_after": None,
        "verification": action.verification,
        "rollback": action.rollback,
        "recovery": {
            "mode": spec.recovery_mode,
            "reversible": spec.reversible,
            "compensation_marker": spec.compensation_marker,
            "instruction": action.rollback,
        },
    }


def _mark_run_failure(
    run: dict[str, Any],
    reason: str,
    directory: Path,
    audit: dict[str, Any],
    moment: datetime,
) -> None:
    applied = any(bool(action.get("applied_at")) for action in run["actions"])
    for action in run["actions"]:
        if action["status"] == "planned":
            action["status"] = "not_applied"
    run["status"] = "partially_applied" if applied else "failed"
    run["verification"] = "failed"
    run["error"] = reason
    run["finished_at"] = _iso(moment)
    run["rollback_available"] = applied
    run_file = directory / f"{run['run_id']}.json"
    write_json_atomic(run_file, run)
    append_audit(
        directory,
        {
            **audit,
            "event": "playbook.run_failed",
            "status": run["status"],
            "error": reason,
        },
    )


def _dry_run_actions(
    playbook: Playbook,
    entries: dict[str, dict[str, Any]],
    actions: list[PlaybookAction],
    target: dict[str, str],
    state: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], str | None]:
    for action in actions:
        entry = entries[action.id]
        entry["resource_key"] = resource_key(action.resource_type, target["id"])
        try:
            before = observe_resource(state, action.resource_type, target["id"])
            expected = expected_transition(action.type, before)
        except (StateConflictError, VerificationError) as exc:
            entry["status"] = "failed"
            entry["error"] = str(exc)
            return entries, str(exc)
        entry["before"] = before
        entry["expected_after"] = expected
        entry["status"] = "planned"
    return entries, None


def execute_playbook(
    playbook: Playbook,
    token: dict[str, Any] | str,
    *,
    incident_id: str | None = None,
    target: dict[str, Any] | None = None,
    actions: Sequence[str] | None = None,
    dry_run: bool = True,
    state_dir: Path | None = None,
    now: datetime | None = None,
    clock: Clock | None = None,
    hook: Hook | None = None,
    key: bytes | None = None,
    root: Path = config.ROOT,
) -> dict[str, Any]:
    """Validate an authenticated approval and run a local simulated playbook."""
    current = _resolve_now(now, clock)
    claims = verify_approval(token, now=current, key=key, root=root)
    expected_target, ordered_actions = _check_binding(
        playbook,
        claims,
        incident_id=incident_id,
        target=target,
        actions=actions,
    )
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    run_id = f"{playbook.id}-{claims.nonce}"
    run_file = directory / f"{run_id}.json"
    audit = _audit_context(run_id, playbook, claims, expected_target, current)
    with store_lock(directory):
        state = load_state_unlocked(directory)
        for used in state["used_approvals"].values():
            if used.get("nonce") == claims.nonce and used.get("approval_id") != claims.approval_id:
                raise AutomationError("approval nonce was already consumed")
        consumed = state["used_approvals"].get(claims.approval_id)
        if consumed is not None:
            if dry_run:
                raise AutomationError(
                    "approval was already consumed by a state-changing run; dry-run rejected"
                )
            if (
                consumed.get("nonce") == claims.nonce
                and consumed.get("playbook_id") == playbook.id
                and consumed.get("incident_id") == claims.incident_id
                and consumed.get("target") == expected_target
                and consumed.get("run_id") == run_id
            ):
                if run_file.is_file():
                    existing = json.loads(run_file.read_text(encoding="utf-8"))
                    if isinstance(existing, dict) and existing.get("dry_run") is False:
                        return existing
                raise AutomationError("approval was already consumed but its run record is missing")
            raise AutomationError("approval replay does not match the consumed approval binding")

        action_entries: dict[str, dict[str, Any]] = {
            action.id: _action_entry(action) for action in ordered_actions
        }
        run: dict[str, Any] = {
            "run_id": run_id,
            "playbook_id": playbook.id,
            "approval_id": claims.approval_id,
            "approval_nonce": claims.nonce,
            "approval_key_id": claims.key_id,
            "incident_id": claims.incident_id,
            "target": expected_target,
            "approved_by": claims.approver,
            "role": claims.role,
            "policy_version": claims.policy_version,
            "requested_actions": [action.id for action in ordered_actions],
            "dry_run": dry_run,
            "state_mutated": False,
            "started_at": _iso(current),
            "status": "planned" if dry_run else "running",
            "actions": [action_entries[action.id] for action in ordered_actions],
            "verification": "planned" if dry_run else "pending",
            "rollback_available": False,
        }
        if dry_run:
            _, error = _dry_run_actions(
                playbook, action_entries, ordered_actions, expected_target, state
            )
            if error is not None:
                for action in ordered_actions:
                    entry = action_entries[action.id]
                    if entry["status"] == "planned":
                        entry["status"] = "not_applied"
                run["status"] = "failed"
                run["verification"] = "failed"
                run["error"] = error
            else:
                run["status"] = "planned"
                run["verification"] = "planned"
            write_json_atomic(run_file, run)
            append_audit(
                directory,
                {
                    **audit,
                    "event": "playbook.dry_run",
                    "status": run["status"],
                    "state_mutated": False,
                    "planned_actions": [entry["id"] for entry in run["actions"]],
                },
            )
            return run

        write_json_atomic(run_file, run)
        state["used_approvals"][claims.approval_id] = {
            "approval_id": claims.approval_id,
            "nonce": claims.nonce,
            "playbook_id": playbook.id,
            "incident_id": claims.incident_id,
            "target": expected_target,
            "actions": sorted(claims.actions),
            "run_id": run_id,
            "consumed_at": _iso(current),
        }
        save_state_unlocked(directory, state)
        append_audit(
            directory,
            {
                **audit,
                "event": "playbook.run_started",
                "actions": [action.id for action in ordered_actions],
            },
        )

        for action in ordered_actions:
            current = _resolve_now(now, clock)
            entry = action_entries[action.id]
            if current >= claims.expires_at:
                entry["status"] = "not_applied" if entry["status"] == "planned" else entry["status"]
                _mark_run_failure(
                    run,
                    "approval token expired during execution",
                    directory,
                    audit,
                    current,
                )
                return run
            key_name = resource_key(action.resource_type, expected_target["id"])
            entry["resource_key"] = key_name
            try:
                before = observe_resource(state, action.resource_type, expected_target["id"])
            except StateConflictError as exc:
                entry["status"] = "failed"
                entry["error"] = str(exc)
                append_audit(
                    directory,
                    {
                        **audit,
                        "event": "playbook.action_failed",
                        "action_id": action.id,
                        "action_type": action.type,
                        "resource_key": key_name,
                        "before": None,
                        "verified": False,
                        "error": str(exc),
                    },
                )
                _mark_run_failure(run, str(exc), directory, audit, current)
                return run
            entry["before"] = before
            entry["status"] = "applying"
            entry["started_at"] = _iso(current)
            write_json_atomic(run_file, run)
            try:
                expected_after = expected_transition(action.type, before)
            except StateConflictError as exc:
                entry["status"] = "failed"
                entry["error"] = str(exc)
                append_audit(
                    directory,
                    {
                        **audit,
                        "event": "playbook.action_failed",
                        "action_id": action.id,
                        "action_type": action.type,
                        "resource_key": key_name,
                        "before": before,
                        "verified": False,
                        "error": str(exc),
                    },
                )
                _mark_run_failure(run, str(exc), directory, audit, current)
                return run

            state["resources"][key_name]["state"] = copy.deepcopy(expected_after)
            context: dict[str, Any] = {
                "run_id": run_id,
                "action_id": action.id,
                "action_type": action.type,
                "resource_key": key_name,
                "before": before,
                "expected_after": copy.deepcopy(expected_after),
                "state": state,
                "run": run,
            }
            if hook is not None:
                hook("after_transition", context)
            save_state_unlocked(directory, state)
            persisted_state = load_state_unlocked(directory)
            persisted = observe_resource(
                persisted_state, action.resource_type, expected_target["id"]
            )
            entry["expected_after"] = copy.deepcopy(expected_after)
            entry["after"] = copy.deepcopy(persisted)
            entry["status"] = "applied_unverified"
            entry["applied_at"] = _iso(current)
            write_json_atomic(run_file, run)
            if hook is not None:
                hook("after_persist", context)

            observed_state = load_state_unlocked(directory)
            try:
                observed = observe_resource(
                    observed_state, action.resource_type, expected_target["id"]
                )
            except StateConflictError as exc:
                entry["status"] = "verification_failed"
                entry["error"] = str(exc)
                append_audit(
                    directory,
                    {
                        **audit,
                        "event": "playbook.transition_verification_failed",
                        "action_id": action.id,
                        "action_type": action.type,
                        "resource_key": key_name,
                        "before": entry["before"],
                        "observed": None,
                        "expected_after": expected_after,
                        "verified": False,
                        "error": str(exc),
                    },
                )
                _mark_run_failure(run, str(exc), directory, audit, current)
                return run
            verify_context: dict[str, Any] = {
                "run_id": run_id,
                "action_id": action.id,
                "action_type": action.type,
                "observed": copy.deepcopy(observed),
                "before": entry["before"],
                "expected_after": copy.deepcopy(expected_after),
            }
            if hook is not None:
                hook("before_verify", verify_context)
            observed_for_verify = verify_context["observed"]
            try:
                verify_transition(action.type, entry["before"], observed_for_verify)
            except VerificationError as exc:
                entry["status"] = "verification_failed"
                entry["verified"] = False
                entry["error"] = str(exc)
                append_audit(
                    directory,
                    {
                        **audit,
                        "event": "playbook.transition_verification_failed",
                        "action_id": action.id,
                        "action_type": action.type,
                        "resource_key": key_name,
                        "before": entry["before"],
                        "observed": observed_for_verify,
                        "expected_after": expected_after,
                        "verified": False,
                        "error": str(exc),
                    },
                )
                _mark_run_failure(run, str(exc), directory, audit, current)
                return run
            entry["status"] = "completed"
            entry["verified"] = True
            entry["verified_at"] = _iso(current)
            entry["error"] = None
            append_audit(
                directory,
                {
                    **audit,
                    "event": "playbook.action_completed",
                    "action_id": action.id,
                    "action_type": action.type,
                    "resource_key": key_name,
                    "destructive": action.destructive,
                    "recovery": entry["recovery"],
                    "before": entry["before"],
                    "after": entry["after"],
                    "verified": True,
                },
            )
            write_json_atomic(run_file, run)

        finished = _resolve_now(now, clock)
        run["status"] = "completed"
        run["verification"] = "verified"
        run["state_mutated"] = True
        run["finished_at"] = _iso(finished)
        run["rollback_available"] = True
        write_json_atomic(run_file, run)
        append_audit(
            directory,
            {
                **audit,
                "event": "playbook.run_completed",
                "status": "completed",
                "verified": True,
                "at": _iso(finished),
            },
        )
        return run


def rollback_playbook(
    run_id: str,
    *,
    state_dir: Path | None = None,
    now: datetime | None = None,
    clock: Clock | None = None,
) -> dict[str, Any]:
    """Roll back reversible simulated transitions and mark compensation requirements."""
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    run_file = directory / f"{run_id}.json"
    with store_lock(directory):
        if not run_file.exists():
            raise AutomationError(f"unknown playbook run: {run_id}")
        run = json.loads(run_file.read_text(encoding="utf-8"))
        current = _resolve_now(now, clock)
        if run.get("dry_run") is True or run.get("status") == "planned":
            raise AutomationError("cannot roll back a dry-run playbook run")
        if run.get("rollback_attempted") is True:
            append_audit(
                directory,
                {
                    "event": "playbook.rollback_replay",
                    "run_id": run_id,
                    "playbook_id": run.get("playbook_id"),
                    "approval_id": run.get("approval_id"),
                    "target": run.get("target"),
                    "approver": run.get("approved_by"),
                    "status": run.get("status"),
                    "at": _iso(current),
                },
            )
            return run
        applied_actions = [action for action in run["actions"] if bool(action.get("applied_at"))]
        if not applied_actions:
            raise AutomationError("playbook run has no applied actions to roll back")
        state = load_state_unlocked(directory)
        rollback_failed = False
        compensation_required = False
        error_message: str | None = None
        for action in reversed(applied_actions):
            action_type = str(action["type"])
            key_name = str(action.get("resource_key", ""))
            try:
                observed_payload = state
                current_state = observe_resource(
                    observed_payload, str(action["resource_type"]), str(run["target"]["id"])
                )
            except (StateConflictError, KeyError) as exc:
                rollback_failed = True
                error_message = f"invalid rollback target: {exc}"
                action["rollback_status"] = "failed"
                action["rollback_error"] = error_message
                break
            after = action.get("after")
            before = action.get("before")
            if not isinstance(after, dict) or not isinstance(before, dict) or not key_name:
                rollback_failed = True
                error_message = "invalid rollback target: missing recorded before/after state"
                action["rollback_status"] = "failed"
                action["rollback_error"] = error_message
                break
            if current_state != after:
                rollback_failed = True
                error_message = (
                    "state conflict during rollback: resource no longer matches "
                    "recorded after state"
                )
                action["rollback_status"] = "failed"
                action["rollback_error"] = error_message
                append_audit(
                    directory,
                    {
                        "event": "playbook.rollback_conflict",
                        "run_id": run_id,
                        "playbook_id": run.get("playbook_id"),
                        "approval_id": run.get("approval_id"),
                        "action_id": action["id"],
                        "resource_key": key_name,
                        "observed": current_state,
                        "expected_after": after,
                        "verified": False,
                        "at": _iso(current),
                    },
                )
                break
            spec = ACTION_SPECS[action_type]
            if spec.reversible:
                state["resources"][key_name]["state"] = copy.deepcopy(before)
                save_state_unlocked(directory, state)
                restored_state = load_state_unlocked(directory)
                restored = observe_resource(
                    restored_state, str(action["resource_type"]), str(run["target"]["id"])
                )
                if restored != before:
                    rollback_failed = True
                    error_message = "verification failed: rollback did not restore recorded state"
                    action["status"] = "verification_failed"
                    action["rollback_status"] = "verification_failed"
                    action["rollback_error"] = error_message
                    append_audit(
                        directory,
                        {
                            "event": "playbook.rollback_verification_failed",
                            "run_id": run_id,
                            "playbook_id": run.get("playbook_id"),
                            "approval_id": run.get("approval_id"),
                            "action_id": action["id"],
                            "resource_key": key_name,
                            "expected_before": before,
                            "observed": restored,
                            "verified": False,
                            "at": _iso(current),
                        },
                    )
                    break
                action["status"] = "rolled_back"
                action["rollback_status"] = "restored"
                action["rollback_verified"] = True
                action["rolled_back_at"] = _iso(current)
                append_audit(
                    directory,
                    {
                        "event": "playbook.action_rolled_back",
                        "run_id": run_id,
                        "playbook_id": run.get("playbook_id"),
                        "approval_id": run.get("approval_id"),
                        "action_id": action["id"],
                        "resource_key": key_name,
                        "before_rollback": after,
                        "after_rollback": restored,
                        "verified": True,
                        "recovery_mode": "restore",
                        "at": _iso(current),
                    },
                )
            else:
                compensated = compensation_state(action_type, current_state)
                state["resources"][key_name]["state"] = compensated
                save_state_unlocked(directory, state)
                compensated_payload = load_state_unlocked(directory)
                observed_compensation = observe_resource(
                    compensated_payload,
                    str(action["resource_type"]),
                    str(run["target"]["id"]),
                )
                try:
                    verify_compensation(action_type, after, observed_compensation)
                except VerificationError as exc:
                    rollback_failed = True
                    error_message = str(exc)
                    action["status"] = "verification_failed"
                    action["rollback_status"] = "verification_failed"
                    action["rollback_error"] = error_message
                    append_audit(
                        directory,
                        {
                            "event": "playbook.compensation_verification_failed",
                            "run_id": run_id,
                            "playbook_id": run.get("playbook_id"),
                            "approval_id": run.get("approval_id"),
                            "action_id": action["id"],
                            "resource_key": key_name,
                            "observed": observed_compensation,
                            "verified": False,
                            "error": error_message,
                            "at": _iso(current),
                        },
                    )
                    break
                compensation_required = True
                action["status"] = "compensation_required"
                action["rollback_status"] = "compensation_required"
                action["compensation_applied"] = True
                action["compensated"] = True
                action["compensation_marker"] = spec.compensation_marker
                action["rolled_back_at"] = _iso(current)
                append_audit(
                    directory,
                    {
                        "event": "playbook.action_compensation_required",
                        "run_id": run_id,
                        "playbook_id": run.get("playbook_id"),
                        "approval_id": run.get("approval_id"),
                        "action_id": action["id"],
                        "resource_key": key_name,
                        "before_compensation": current_state,
                        "after_compensation": observed_compensation,
                        "compensation_marker": spec.compensation_marker,
                        "verified": True,
                        "recovery_mode": "compensation",
                        "at": _iso(current),
                    },
                )
        run["rollback_attempted"] = True
        if rollback_failed:
            run["rollback_status"] = "failed"
            run["rollback_error"] = error_message
            run["status"] = "partially_applied" if compensation_required else "failed"
        elif compensation_required:
            run["status"] = "compensation_required"
            run["rollback_status"] = "compensation_required"
            run["rollback_available"] = False
            run["rolled_back_at"] = _iso(current)
        else:
            run["status"] = "rolled_back"
            run["rollback_status"] = "restored"
            run["rollback_available"] = False
            run["rolled_back_at"] = _iso(current)
        write_json_atomic(run_file, run)
        append_audit(
            directory,
            {
                "event": "playbook.rollback_completed",
                "run_id": run_id,
                "playbook_id": run.get("playbook_id"),
                "approval_id": run.get("approval_id"),
                "status": run["status"],
                "rollback_status": run.get("rollback_status"),
                "verified": not rollback_failed,
                "at": _iso(current),
            },
        )
        return run


def recover_playbook_run(
    run_id: str,
    *,
    state_dir: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Recover an interrupted or partially applied run only from verified resource state."""
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    run_file = directory / f"{run_id}.json"
    with store_lock(directory):
        if not run_file.exists():
            raise AutomationError(f"unknown playbook run: {run_id}")
        run = json.loads(run_file.read_text(encoding="utf-8"))
        current = _resolve_now(now, None)
        if run.get("dry_run") is True:
            raise AutomationError("dry-run runs cannot be recovered as applied state")
        if run.get("status") in {
            "completed",
            "rolled_back",
            "compensation_required",
        }:
            return run
        state = load_state_unlocked(directory)
        recovery_failed = False
        error_message: str | None = None
        applied_and_verified = 0
        for action in run.get("actions", []):
            status = action.get("status")
            if status not in {
                "applying",
                "applied_unverified",
                "completed",
                "verification_failed",
            } and not action.get("applied_at"):
                continue
            before = action.get("before")
            if not isinstance(before, dict):
                recovery_failed = True
                error_message = "recovery cannot verify action without initial state"
                break
            try:
                observed = observe_resource(
                    state, str(action["resource_type"]), str(run["target"]["id"])
                )
                verify_transition(str(action["type"]), before, observed)
            except (StateConflictError, VerificationError) as exc:
                recovery_failed = True
                error_message = f"recovery verification failed: {exc}"
                action["recovery_verification_failed"] = True
                action["recovery_error"] = str(exc)
                append_audit(
                    directory,
                    {
                        "event": "playbook.recovery_verification_failed",
                        "run_id": run_id,
                        "playbook_id": run.get("playbook_id"),
                        "approval_id": run.get("approval_id"),
                        "action_id": action.get("id"),
                        "verified": False,
                        "error": str(exc),
                        "at": _iso(current),
                    },
                )
                break
            if status != "completed":
                action["status"] = "completed"
                action["verified"] = True
                action["verified_at"] = _iso(current)
                action["recovered_verified"] = True
                action["error"] = None
            applied_and_verified += 1
        if recovery_failed:
            run["status"] = "partially_applied" if applied_and_verified else "failed"
            run["recovery_verified"] = False
            run["error"] = error_message
            run["recovered_at"] = _iso(current)
        elif applied_and_verified == len(run.get("requested_actions", [])):
            run["status"] = "completed"
            run["verification"] = "verified"
            run["state_mutated"] = True
            run["recovery_verified"] = True
            run["finished_at"] = _iso(current)
            run["rollback_available"] = True
            run["recovered_at"] = _iso(current)
        elif applied_and_verified > 0:
            run["status"] = "partially_applied"
            run["recovery_verified"] = True
            run["error"] = "interrupted run recovered as partially applied"
            run["recovered_at"] = _iso(current)
            run["rollback_available"] = True
        else:
            run["status"] = "failed"
            run["recovery_verified"] = True
            run["error"] = "interrupted before applying any action"
            run["recovered_at"] = _iso(current)
        write_json_atomic(run_file, run)
        append_audit(
            directory,
            {
                "event": "playbook.recovered",
                "run_id": run_id,
                "playbook_id": run.get("playbook_id"),
                "approval_id": run.get("approval_id"),
                "target": run.get("target"),
                "approver": run.get("approved_by"),
                "status": run["status"],
                "recovery_verified": bool(run.get("recovery_verified")),
                "error": run.get("error"),
                "at": _iso(current),
            },
        )
        return run


def recover_incomplete_runs(
    *,
    state_dir: Path | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    if not directory.exists():
        return []
    recovered: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        if payload.get("dry_run") is True:
            continue
        if payload.get("status") in {"running", "partially_applied"}:
            recovered.append(
                recover_playbook_run(str(payload["run_id"]), state_dir=directory, now=now)
            )
    return recovered


def seed_synthetic_target(
    target_type: str,
    target_id: str,
    *,
    state_dir: Path | None = None,
    overwrite: bool = False,
) -> list[str]:
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    normalize_target({"type": target_type, "id": target_id})
    return seed_target(directory, target_type, target_id, overwrite=overwrite)


def inspect_state(state_dir: Path | None = None) -> dict[str, Any]:
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    with store_lock(directory):
        return load_state_unlocked(directory)


def run_path(run_id: str, state_dir: Path | None = None) -> Path:
    directory = state_dir or (config.ROOT / "lab" / "data" / "playbooks")
    return directory / f"{run_id}.json"


__all__ = [
    "DEFAULT_POLICY_VERSION",
    "Playbook",
    "PlaybookAction",
    "discover_playbooks",
    "execute_playbook",
    "inspect_state",
    "issue_approval",
    "load_playbooks",
    "load_synthetic_key",
    "recover_incomplete_runs",
    "recover_playbook_run",
    "rollback_playbook",
    "run_path",
    "seed_synthetic_target",
]
