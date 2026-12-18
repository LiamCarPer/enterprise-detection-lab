"""Bounded local resource state machine for simulated response actions.

The registry contains harmless synthetic resources only. It never represents or contacts
an external system. All transitions are local dictionary changes persisted atomically
under an exclusive file lock.
"""

from __future__ import annotations

import copy
import fcntl
import json
import os
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .errors import AutomationError, StateConflictError, VerificationError
from .loader import load_json

RESOURCE_TYPES = (
    "identity",
    "sessions",
    "oauth_grant",
    "service_identity",
    "credential",
    "permission",
    "destination_policy",
)
STATE_SCHEMA_PATH = config.SCHEMAS_DIR / "response-state.schema.json"
STATE_FILENAME = "state.json"
LOCK_FILENAME = ".state.lock"


@dataclass(frozen=True)
class ActionSpec:
    resource_type: str
    reversible: bool
    recovery_mode: str
    compensation_marker: str | None


ACTION_SPECS: dict[str, ActionSpec] = {
    "revoke_sessions": ActionSpec("sessions", False, "compensation", "reauthentication_required"),
    "disable_user": ActionSpec("identity", True, "restore", None),
    "revoke_oauth_grant": ActionSpec(
        "oauth_grant", False, "compensation", "regrant_approval_required"
    ),
    "remove_service_principal_owner": ActionSpec(
        "service_identity", False, "compensation", "onboarding_review_required"
    ),
    "deactivate_access_key": ActionSpec(
        "credential", False, "compensation", "replacement_credential_required"
    ),
    "remove_role_trust": ActionSpec(
        "permission", False, "compensation", "reviewed_policy_required"
    ),
    "rotate_secret": ActionSpec(
        "credential", False, "compensation", "replacement_credential_required"
    ),
    "block_destination": ActionSpec("destination_policy", True, "restore", None),
}

_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()
_LOCAL = threading.local()


def default_resource_state(resource_type: str) -> dict[str, Any]:
    defaults: dict[str, dict[str, Any]] = {
        "identity": {"disabled": False, "mfa_enforced": True, "account_type": "synthetic"},
        "sessions": {
            "active_sessions": ["sess-synthetic-1", "sess-synthetic-2"],
            "revocation_epoch": 0,
            "reauthentication_required": False,
        },
        "oauth_grant": {
            "granted": True,
            "consent_revoked": False,
            "scopes": ["mail.read"],
            "regrant_approval_required": False,
        },
        "service_identity": {
            "owners": ["synthetic-owner-1"],
            "enabled": True,
            "onboarding_review_required": False,
        },
        "credential": {
            "access_key_active": True,
            "secret_version": 1,
            "old_secret_valid": True,
            "replacement_credential_required": False,
        },
        "permission": {
            "trust_external": True,
            "role_trust_principals": ["synthetic-external-role"],
            "reviewed_policy_required": False,
        },
        "destination_policy": {
            "blocked": False,
            "destination": "198.51.100.50",
        },
    }
    if resource_type not in defaults:
        raise AutomationError(f"unknown synthetic resource type: {resource_type}")
    return copy.deepcopy(defaults[resource_type])


def resource_key(resource_type: str, resource_id: str) -> str:
    return f"{resource_type}:{resource_id}"


def _thread_lock(directory: Path) -> threading.RLock:
    key = str(directory.resolve())
    with _LOCKS_GUARD:
        lock = _LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCKS[key] = lock
        return lock


@contextmanager
def store_lock(state_dir: Path) -> Iterator[None]:
    """Serialize one local state directory across threads and processes."""
    state_dir.mkdir(parents=True, exist_ok=True)
    key = str(state_dir.resolve())
    depths: dict[str, int] = getattr(_LOCAL, "depths", {})
    if not hasattr(_LOCAL, "depths"):
        _LOCAL.depths = depths
    if depths.get(key, 0) > 0:
        depths[key] += 1
        try:
            yield
        finally:
            depths[key] -= 1
        return
    lock = _thread_lock(state_dir)
    with lock:
        lock_path = state_dir / LOCK_FILENAME
        with lock_path.open("a+", encoding="utf-8") as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            depths[key] = 1
            try:
                yield
            finally:
                depths[key] = 0
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    _write_json_atomic(path, payload)


def append_audit(state_dir: Path, payload: dict[str, Any]) -> None:
    """Append one attributable audit record. The caller must hold the store lock."""
    state_dir.mkdir(parents=True, exist_ok=True)
    audit_path = state_dir / "audit.jsonl"
    with audit_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


@lru_cache(maxsize=1)
def _state_validator() -> Draft202012Validator:
    schema = load_json(STATE_SCHEMA_PATH)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_state_payload(payload: dict[str, Any]) -> None:
    errors = sorted(
        _state_validator().iter_errors(payload),
        key=lambda error: tuple(str(part) for part in error.path),
    )
    if errors:
        raise AutomationError(f"response state is invalid: {errors[0].message}")


def empty_state() -> dict[str, Any]:
    return {"version": 1, "resources": {}, "used_approvals": {}}


def load_state_unlocked(state_dir: Path) -> dict[str, Any]:
    path = state_dir / STATE_FILENAME
    if not path.exists():
        return empty_state()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AutomationError(f"cannot read response state: {path}") from exc
    if not isinstance(payload, dict):
        raise AutomationError("response state must be an object")
    validate_state_payload(payload)
    return payload


def save_state_unlocked(state_dir: Path, payload: dict[str, Any]) -> None:
    validate_state_payload(payload)
    _write_json_atomic(state_dir / STATE_FILENAME, payload)


def read_state(state_dir: Path) -> dict[str, Any]:
    with store_lock(state_dir):
        return load_state_unlocked(state_dir)


def seed_resource(
    state_dir: Path,
    resource_type: str,
    resource_id: str,
    *,
    state: dict[str, Any] | None = None,
    source: str = "local-synthetic-fixture",
    overwrite: bool = False,
) -> dict[str, Any]:
    """Seed one harmless synthetic resource. Existing resources are preserved by default."""
    if not resource_id or len(resource_id) > 300:
        raise AutomationError("synthetic resource id must be a non-empty string")
    if resource_type not in RESOURCE_TYPES:
        raise AutomationError(f"unknown synthetic resource type: {resource_type}")
    resolved = copy.deepcopy(state) if state is not None else default_resource_state(resource_type)
    record = {
        "type": resource_type,
        "id": resource_id,
        "state": resolved,
        "provenance": {
            "synthetic": True,
            "source": source,
            "label": "harmless local response simulation state",
        },
    }
    key = resource_key(resource_type, resource_id)
    with store_lock(state_dir):
        payload = load_state_unlocked(state_dir)
        if key in payload["resources"] and not overwrite:
            return payload["resources"][key]
        payload["resources"][key] = record
        save_state_unlocked(state_dir, payload)
        return record


def seed_target(
    state_dir: Path,
    target_type: str,
    target_id: str,
    *,
    overrides: dict[str, dict[str, Any]] | None = None,
    overwrite: bool = False,
) -> list[str]:
    """Seed synthetic resources for all modeled types under an exact target id."""
    if not target_id or not target_type:
        raise AutomationError("target type and id are required to seed synthetic resources")
    seeded: list[str] = []
    with store_lock(state_dir):
        payload = load_state_unlocked(state_dir)
        for resource_type in RESOURCE_TYPES:
            key = resource_key(resource_type, target_id)
            if key in payload["resources"] and not overwrite:
                seeded.append(key)
                continue
            state = (
                copy.deepcopy(overrides[resource_type])
                if overrides and resource_type in overrides
                else default_resource_state(resource_type)
            )
            payload["resources"][key] = {
                "type": resource_type,
                "id": target_id,
                "state": state,
                "provenance": {
                    "synthetic": True,
                    "source": f"seed_target:{target_type}",
                    "label": "harmless local response simulation state",
                },
            }
            seeded.append(key)
        save_state_unlocked(state_dir, payload)
    return seeded


def observe_resource(payload: dict[str, Any], resource_type: str, target_id: str) -> dict[str, Any]:
    key = resource_key(resource_type, target_id)
    record = payload["resources"].get(key)
    if not isinstance(record, dict):
        raise StateConflictError(f"missing synthetic target resource: {resource_type}/{target_id}")
    observed = record.get("state")
    if not isinstance(observed, dict):
        raise StateConflictError(f"synthetic resource state is malformed: {key}")
    return copy.deepcopy(observed)


def _require(state: dict[str, Any], field: str, expected_type: type[Any]) -> Any:
    value = state.get(field)
    if not isinstance(value, expected_type):
        raise StateConflictError(
            f"state conflict: field {field!r} must be {expected_type.__name__}"
        )
    return value


def expected_transition(action_type: str, before: dict[str, Any]) -> dict[str, Any]:
    """Compute the allowed local transition from the observed initial state."""
    spec = ACTION_SPECS.get(action_type)
    if spec is None:
        raise AutomationError(f"unsupported simulated action type: {action_type}")
    after = copy.deepcopy(before)
    if action_type == "revoke_sessions":
        active = _require(before, "active_sessions", list)
        if not active:
            raise StateConflictError("state conflict: no active sessions to revoke")
        epoch = _require(before, "revocation_epoch", int)
        after["active_sessions"] = []
        after["revocation_epoch"] = epoch + 1
    elif action_type == "disable_user":
        disabled = _require(before, "disabled", bool)
        if disabled:
            raise StateConflictError("state conflict: identity is already disabled")
        after["disabled"] = True
    elif action_type == "revoke_oauth_grant":
        granted = _require(before, "granted", bool)
        revoked = _require(before, "consent_revoked", bool)
        if not granted or revoked:
            raise StateConflictError("state conflict: OAuth grant is already revoked")
        after["granted"] = False
        after["consent_revoked"] = True
    elif action_type == "remove_service_principal_owner":
        owners = _require(before, "owners", list)
        if not owners:
            raise StateConflictError("state conflict: service principal has no owner to remove")
        after["owners"] = []
    elif action_type == "deactivate_access_key":
        active = _require(before, "access_key_active", bool)
        if not active:
            raise StateConflictError("state conflict: access key is already inactive")
        after["access_key_active"] = False
    elif action_type == "remove_role_trust":
        external = _require(before, "trust_external", bool)
        if not external:
            raise StateConflictError("state conflict: role trust is already restricted")
        after["trust_external"] = False
        _require(before, "role_trust_principals", list)
        after["role_trust_principals"] = []
    elif action_type == "rotate_secret":
        version = _require(before, "secret_version", int)
        valid = _require(before, "old_secret_valid", bool)
        if not valid:
            raise StateConflictError("state conflict: secret was already rotated")
        after["secret_version"] = version + 1
        after["old_secret_valid"] = False
    elif action_type == "block_destination":
        blocked = _require(before, "blocked", bool)
        if blocked:
            raise StateConflictError("state conflict: destination is already blocked")
        after["blocked"] = True
    else:  # pragma: no cover - guarded by ACTION_SPECS
        raise AutomationError(f"unsupported simulated action type: {action_type}")
    return after


def verify_transition(action_type: str, before: dict[str, Any], observed: dict[str, Any]) -> None:
    expected = expected_transition(action_type, before)
    if observed != expected:
        raise VerificationError(
            f"verification failed: observed state does not match expected {action_type} transition"
        )


def compensation_state(action_type: str, after: dict[str, Any]) -> dict[str, Any]:
    spec = ACTION_SPECS.get(action_type)
    if spec is None or spec.reversible or spec.compensation_marker is None:
        raise AutomationError(f"action {action_type!r} has no compensation semantics")
    compensated = copy.deepcopy(after)
    compensated[spec.compensation_marker] = True
    return compensated


def verify_compensation(action_type: str, after: dict[str, Any], observed: dict[str, Any]) -> None:
    expected = compensation_state(action_type, after)
    if observed != expected:
        raise VerificationError(
            f"verification failed: compensation marker missing for {action_type}"
        )
