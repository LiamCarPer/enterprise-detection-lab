"""Synthetic local approval issuance using standard signed JWTs.

The issuer mints HS256 tokens with a committed, non-secret synthetic lab key. The
executor verifies tokens in ``approval_verifier``; neither module performs containment.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt

from . import config
from .errors import AutomationError
from .loader import load_json

APPROVAL_ALGORITHM = "HS256"
APPROVAL_AUDIENCE = "edl-response-executor"
APPROVAL_ISSUER = "edl-approval-issuer"
APPROVAL_KEY_ID = "edl-synthetic-lab-2026"
DEFAULT_POLICY_VERSION = "1.0"
SYNTHETIC_KEY_PATH = Path("lab") / "keys" / "synthetic-approval.key"
APPROVAL_SCHEMA_PATH = config.SCHEMAS_DIR / "approval.schema.json"
_AGENT_IDENTITIES = frozenset({"agent", "ai-agent", "automation-agent"})
_TARGET_TYPE = re.compile(r"^[a-z][a-z0-9_]*$")
_ACTION_ID = re.compile(r"^A[0-9]{2}$")


@dataclass(frozen=True)
class ApprovalClaims:
    approval_id: str
    nonce: str
    incident_id: str
    playbook_id: str
    target: dict[str, str]
    actions: tuple[str, ...]
    approver: str
    role: str
    policy_version: str
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    key_id: str


def load_synthetic_key(root: Path = config.ROOT) -> bytes:
    """Load the committed synthetic HS256 key. It is deliberately not a secret."""
    path = root / SYNTHETIC_KEY_PATH
    try:
        key = path.read_bytes().strip()
    except OSError as exc:
        raise AutomationError(f"cannot read synthetic approval key: {path}") from exc
    if len(key) < 32:
        raise AutomationError("synthetic approval key must be at least 32 bytes")
    return key


def normalize_target(target: dict[str, Any]) -> dict[str, str]:
    if not isinstance(target, dict) or set(target) != {"type", "id"}:
        raise AutomationError("approval target must contain exactly type and id")
    target_type = target.get("type")
    target_id = target.get("id")
    if not isinstance(target_type, str) or not _TARGET_TYPE.fullmatch(target_type):
        raise AutomationError("approval target type must be lowercase snake_case")
    if not isinstance(target_id, str) or not target_id or len(target_id) > 300:
        raise AutomationError("approval target id must be a non-empty string up to 300 characters")
    if target_id != target_id.strip() or any(ord(char) < 32 for char in target_id):
        raise AutomationError("approval target id cannot contain control characters or padding")
    return {"type": target_type, "id": target_id}


def make_target(target_type: str, target_id: str) -> dict[str, str]:
    return normalize_target({"type": target_type, "id": target_id})


def validate_approver(approved_by: str, role: str) -> None:
    identity = approved_by.strip()
    lowered = identity.lower()
    role_lowered = role.strip().lower()
    if not identity or len(identity) > 200:
        raise AutomationError("approval requires a non-empty approver identity")
    if (
        lowered in _AGENT_IDENTITIES
        or lowered.startswith(("agent:", "agent/"))
        or role_lowered == "agent"
        or role_lowered.startswith(("agent:", "ai-agent"))
    ):
        raise AutomationError("agent output cannot authorize its own containment action")
    if not role.strip() or len(role) > 100:
        raise AutomationError("approval requires a non-empty approver role")


def _normalize_actions(actions: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if not actions:
        raise AutomationError("approval requires at least one allowed action")
    cleaned: list[str] = []
    for action in actions:
        if not isinstance(action, str) or not _ACTION_ID.fullmatch(action):
            raise AutomationError(f"invalid action identifier in approval: {action!r}")
        cleaned.append(action)
    if len(set(cleaned)) != len(cleaned):
        raise AutomationError("approval action set must not contain duplicates")
    return tuple(sorted(cleaned))


@dataclass(frozen=True)
class ApprovalIssuer:
    """Mint signed approvals. The executor never calls this class."""

    key: bytes
    key_id: str = APPROVAL_KEY_ID

    @classmethod
    def from_lab(cls, root: Path = config.ROOT) -> ApprovalIssuer:
        return cls(key=load_synthetic_key(root))

    def issue(
        self,
        *,
        incident_id: str,
        playbook_id: str,
        target: dict[str, Any],
        actions: list[str] | tuple[str, ...],
        approved_by: str,
        role: str,
        policy_version: str,
        ttl_seconds: int = 900,
        now: datetime | None = None,
        approval_id: str | None = None,
        nonce: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(incident_id, str) or len(incident_id.strip()) < 3:
            raise AutomationError("approval requires an incident identity")
        if not isinstance(playbook_id, str) or not re.fullmatch(r"PB-[0-9]{3}", playbook_id):
            raise AutomationError("approval requires a valid playbook identity")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise AutomationError("approval requires a policy version")
        validate_approver(approved_by, role)
        normalized_target = normalize_target(target)
        action_set = _normalize_actions(actions)
        if not isinstance(ttl_seconds, int) or ttl_seconds < 60 or ttl_seconds > 86400:
            raise AutomationError("approval token TTL must be between 60 and 86400 seconds")
        issued = (now or datetime.now(UTC)).astimezone(UTC)
        issued_ts = int(issued.timestamp())
        expires_ts = int((issued + timedelta(seconds=ttl_seconds)).timestamp())
        jti = approval_id or str(uuid.uuid4())
        token_nonce = nonce or uuid.uuid4().hex
        if not isinstance(jti, str) or len(jti) < 8:
            raise AutomationError("approval identifier must have at least 8 characters")
        if not isinstance(token_nonce, str) or len(token_nonce) < 8:
            raise AutomationError("approval nonce must have at least 8 characters")
        claims: dict[str, Any] = {
            "iss": APPROVAL_ISSUER,
            "aud": APPROVAL_AUDIENCE,
            "sub": approved_by,
            "jti": jti,
            "iat": issued_ts,
            "nbf": issued_ts,
            "exp": expires_ts,
            "nonce": token_nonce,
            "incident_id": incident_id,
            "playbook_id": playbook_id,
            "target": normalized_target,
            "actions": list(action_set),
            "role": role,
            "policy_version": policy_version,
        }
        encoded = jwt.encode(
            claims,
            self.key,
            algorithm=APPROVAL_ALGORITHM,
            headers={"kid": self.key_id, "typ": "JWT"},
        )
        if not isinstance(encoded, str):
            raise AutomationError("approval issuer did not produce a signed token")
        return {
            "token": encoded,
            "token_type": "JWT",
            "algorithm": APPROVAL_ALGORITHM,
            "key_id": self.key_id,
        }


def load_approval_schema() -> dict[str, Any]:
    schema = load_json(APPROVAL_SCHEMA_PATH)
    if not isinstance(schema, dict):
        raise AutomationError("approval schema must be an object")
    return schema
