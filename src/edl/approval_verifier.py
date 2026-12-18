"""Independent verification of signed response approvals.

This module only verifies issuer-signed JWTs. It never mints, broadens, or transforms an
approval and never touches resource state.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jwt
from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .approvals import (
    APPROVAL_ALGORITHM,
    APPROVAL_AUDIENCE,
    APPROVAL_ISSUER,
    APPROVAL_KEY_ID,
    ApprovalClaims,
    load_approval_schema,
    load_synthetic_key,
    validate_approver,
)
from .errors import AutomationError

_ENVELOPE_FIELDS = frozenset({"token", "token_type", "algorithm", "key_id"})


def _extract_token(token: dict[str, Any] | str, key_id: str) -> str:
    if isinstance(token, str):
        raw = token
    elif isinstance(token, dict):
        unknown = set(token) - _ENVELOPE_FIELDS
        if unknown:
            raise AutomationError("approval token envelope has unexpected fields")
        if token.get("token_type", "JWT") != "JWT":
            raise AutomationError("approval token type must be JWT")
        if token.get("algorithm", APPROVAL_ALGORITHM) != APPROVAL_ALGORITHM:
            raise AutomationError("approval token algorithm must be HS256")
        if token.get("key_id", key_id) != key_id:
            raise AutomationError("approval token references an unknown synthetic key")
        token_value = token.get("token")
        if not isinstance(token_value, str):
            raise AutomationError("approval token must be a signed JWT string")
        raw = token_value
    else:
        raise AutomationError("approval token must be a signed JWT string or envelope")
    if not raw or raw.count(".") != 2:
        raise AutomationError("approval token is not a valid signed JWT")
    return raw


def _decode(
    raw: str,
    key: bytes,
    key_id: str,
) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(raw)
    except jwt.InvalidTokenError as exc:
        raise AutomationError("approval token header is invalid") from exc
    if header.get("alg") != APPROVAL_ALGORITHM:
        raise AutomationError("approval token algorithm is not allowed")
    if header.get("kid") != key_id:
        raise AutomationError("approval token references an unknown synthetic key")
    try:
        payload = jwt.decode(
            raw,
            key,
            algorithms=[APPROVAL_ALGORITHM],
            audience=APPROVAL_AUDIENCE,
            issuer=APPROVAL_ISSUER,
            options={
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": True,
                "verify_iss": True,
            },
        )
    except jwt.InvalidSignatureError as exc:
        raise AutomationError("approval token signature is invalid") from exc
    except jwt.InvalidAudienceError as exc:
        raise AutomationError("approval token audience is invalid") from exc
    except jwt.InvalidIssuerError as exc:
        raise AutomationError("approval token issuer is invalid") from exc
    except jwt.InvalidTokenError as exc:
        raise AutomationError("approval token is malformed") from exc
    if not isinstance(payload, dict):
        raise AutomationError("approval token claims must be an object")
    validator = Draft202012Validator(load_approval_schema(), format_checker=FormatChecker())
    errors = sorted(
        validator.iter_errors(payload), key=lambda error: tuple(str(p) for p in error.path)
    )
    if errors:
        raise AutomationError(f"approval token claims are invalid: {errors[0].message}")
    return payload


def verify_approval(
    token: dict[str, Any] | str,
    *,
    now: datetime | None = None,
    key: bytes | None = None,
    root: Path = config.ROOT,
    key_id: str = APPROVAL_KEY_ID,
) -> ApprovalClaims:
    """Verify signature, standard claims, and validity time without trusting callers."""
    raw = _extract_token(token, key_id)
    verification_key = key if key is not None else load_synthetic_key(root)
    if len(verification_key) < 32:
        raise AutomationError("verification key must be at least 32 bytes")
    payload = _decode(raw, verification_key, key_id)
    current = (now or datetime.now(UTC)).astimezone(UTC)
    current_ts = current.timestamp()
    issued_ts = int(payload["iat"])
    not_before_ts = int(payload["nbf"])
    expires_ts = int(payload["exp"])
    if expires_ts <= current_ts:
        raise AutomationError("approval token has expired")
    if not_before_ts > current_ts:
        raise AutomationError("approval token is not yet valid")
    if issued_ts > current_ts:
        raise AutomationError("approval token issuance time is in the future")
    if expires_ts <= issued_ts or not_before_ts < issued_ts:
        raise AutomationError("approval token validity window is invalid")
    validate_approver(str(payload["sub"]), str(payload["role"]))
    target = payload["target"]
    return ApprovalClaims(
        approval_id=str(payload["jti"]),
        nonce=str(payload["nonce"]),
        incident_id=str(payload["incident_id"]),
        playbook_id=str(payload["playbook_id"]),
        target={"type": str(target["type"]), "id": str(target["id"])},
        actions=tuple(str(action) for action in payload["actions"]),
        approver=str(payload["sub"]),
        role=str(payload["role"]),
        policy_version=str(payload["policy_version"]),
        issued_at=datetime.fromtimestamp(issued_ts, UTC),
        not_before=datetime.fromtimestamp(not_before_ts, UTC),
        expires_at=datetime.fromtimestamp(expires_ts, UTC),
        key_id=str(key_id),
    )
