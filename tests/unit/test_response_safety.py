from __future__ import annotations

import base64
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pytest
from jsonschema import Draft202012Validator

from edl import config
from edl.approval_verifier import verify_approval
from edl.approvals import (
    APPROVAL_ALGORITHM,
    APPROVAL_AUDIENCE,
    APPROVAL_ISSUER,
    APPROVAL_KEY_ID,
    ApprovalIssuer,
    load_approval_schema,
    load_synthetic_key,
)
from edl.automation import (
    Playbook,
    execute_playbook,
    inspect_state,
    issue_approval,
    load_playbooks,
    recover_incomplete_runs,
    recover_playbook_run,
    rollback_playbook,
    run_path,
    seed_synthetic_target,
)
from edl.errors import (
    AutomationError,
    StateConflictError,
    VerificationError,
)
from edl.loader import load_json
from edl.response_state import (
    ACTION_SPECS,
    RESOURCE_TYPES,
    compensation_state,
    default_resource_state,
    expected_transition,
    load_state_unlocked,
    observe_resource,
    read_state,
    save_state_unlocked,
    seed_resource,
    seed_target,
    store_lock,
    validate_state_payload,
    verify_compensation,
    verify_transition,
)

TARGET = {"type": "identity", "id": "analyst@example.test"}
INCIDENT = "INC-2026-001"
START = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)


def _playbooks() -> dict[str, Playbook]:
    return {playbook.id: playbook for playbook in load_playbooks()}


def _playbook(playbook_id: str = "PB-001") -> Playbook:
    return _playbooks()[playbook_id]


def _issue(
    playbook: Playbook | None = None,
    *,
    target: dict[str, str] | None = None,
    incident_id: str = INCIDENT,
    actions: list[str] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    active = playbook or _playbook()
    kwargs: dict[str, Any] = {
        "incident_id": incident_id,
        "target": target or TARGET,
        "approved_by": "responder",
        "role": active.approval_role,
    }
    kwargs.update(overrides)
    if actions is not None:
        kwargs["actions"] = actions
    return issue_approval(active, **kwargs)


def _seed(target: dict[str, str] | None = None, *, state_dir: Path) -> None:
    exact = target or TARGET
    seed_synthetic_target(exact["type"], exact["id"], state_dir=state_dir)


def _audit_events(state_dir: Path) -> list[dict[str, Any]]:
    path = state_dir / "audit.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_signed_approval_is_standard_jwt_and_tampering_is_rejected(tmp_path: Path) -> None:
    playbook = _playbook()
    token = _issue(playbook, now=START)
    claims = verify_approval(token, now=START)
    assert claims.approver == "responder"
    assert claims.incident_id == INCIDENT
    assert claims.target == TARGET
    assert claims.actions == ("A01", "A02", "A03", "A04")
    assert claims.policy_version == playbook.policy_version
    assert claims.expires_at == START + timedelta(seconds=playbook.token_ttl_seconds)
    header = jwt.get_unverified_header(token["token"])
    assert header["alg"] == APPROVAL_ALGORITHM
    assert header["kid"] == APPROVAL_KEY_ID
    assert verify_approval(token["token"], now=START).approval_id == claims.approval_id
    assert (
        verify_approval(
            token, now=START + timedelta(seconds=playbook.token_ttl_seconds - 1)
        ).approval_id
        == claims.approval_id
    )

    payload = jwt.decode(
        token["token"],
        load_synthetic_key(),
        algorithms=[APPROVAL_ALGORITHM],
        audience=APPROVAL_AUDIENCE,
        issuer=APPROVAL_ISSUER,
        options={"verify_exp": False, "verify_nbf": False, "verify_iat": False},
    )
    schema = load_approval_schema()
    Draft202012Validator(schema).validate(payload)

    head, body, signature = token["token"].split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    with pytest.raises(AutomationError, match="signature"):
        verify_approval(f"{head}.{body}.{flipped}", now=START)

    decoded = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    decoded["target"] = {"type": "identity", "id": "other@example.test"}
    forged_body = (
        base64.urlsafe_b64encode(json.dumps(decoded, separators=(",", ":")).encode())
        .decode()
        .rstrip("=")
    )
    with pytest.raises(AutomationError, match="signature"):
        verify_approval(f"{head}.{forged_body}.{signature}", now=START)

    wrong_key_issuer = ApprovalIssuer(key=b"k" * 40)
    wrong_key_token = wrong_key_issuer.issue(
        incident_id=INCIDENT,
        playbook_id=playbook.id,
        target=TARGET,
        actions=["A01", "A02", "A03", "A04"],
        approved_by="responder",
        role=playbook.approval_role,
        policy_version=playbook.policy_version,
        now=START,
    )
    with pytest.raises(AutomationError, match="signature"):
        verify_approval(wrong_key_token, now=START)

    with pytest.raises(AutomationError, match="agent output"):
        _issue(playbook, approved_by="agent")
    with pytest.raises(AutomationError, match="not authorized"):
        _issue(playbook, role="agent")
    agent_claims = {
        "iss": APPROVAL_ISSUER,
        "aud": APPROVAL_AUDIENCE,
        "sub": "agent",
        "jti": "approval-agent-0001",
        "iat": int(START.timestamp()),
        "nbf": int(START.timestamp()),
        "exp": int((START + timedelta(seconds=900)).timestamp()),
        "nonce": "nonceagent0001",
        "incident_id": INCIDENT,
        "playbook_id": playbook.id,
        "target": TARGET,
        "actions": ["A01", "A02", "A03", "A04"],
        "role": playbook.approval_role,
        "policy_version": playbook.policy_version,
    }
    agent_token = jwt.encode(
        agent_claims,
        load_synthetic_key(),
        algorithm=APPROVAL_ALGORITHM,
        headers={"kid": APPROVAL_KEY_ID},
    )
    with pytest.raises(AutomationError, match="agent output"):
        verify_approval(agent_token, now=START)
    assert tmp_path.exists()


def test_approval_binding_rejects_expiry_scope_and_unauthorized_roles(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, now=START)
    with pytest.raises(AutomationError, match="target does not match"):
        execute_playbook(
            playbook,
            token,
            target={"type": "identity", "id": "other@example.test"},
            now=START,
            state_dir=tmp_path,
        )
    with pytest.raises(AutomationError, match="incident does not match"):
        execute_playbook(playbook, token, incident_id="INC-OTHER", now=START, state_dir=tmp_path)
    with pytest.raises(AutomationError, match="action set does not match"):
        execute_playbook(playbook, token, actions=["A01"], now=START, state_dir=tmp_path)
    with pytest.raises(AutomationError, match="different playbook"):
        execute_playbook(_playbook("PB-002"), token, now=START, state_dir=tmp_path)
    with pytest.raises(AutomationError, match="expired"):
        execute_playbook(
            playbook,
            token,
            now=START + timedelta(seconds=playbook.token_ttl_seconds),
            state_dir=tmp_path,
        )
    with pytest.raises(AutomationError, match="not yet valid"):
        verify_approval(token, now=START - timedelta(seconds=1))

    subset = _issue(playbook, actions=["A01", "A02"], now=START)
    with pytest.raises(AutomationError, match="action set does not match"):
        execute_playbook(playbook, subset, now=START, state_dir=tmp_path)
    with pytest.raises(AutomationError, match="action set does not match"):
        execute_playbook(
            playbook, token, actions=["A01", "A02", "A03"], now=START, state_dir=tmp_path
        )
    with pytest.raises(AutomationError, match="not part of playbook"):
        _issue(playbook, actions=["A99"])
    with pytest.raises(AutomationError, match="duplicates"):
        _issue(playbook, actions=["A01", "A01"])
    with pytest.raises(AutomationError, match="at least one"):
        _issue(playbook, actions=[])

    issuer = ApprovalIssuer.from_lab()
    wrong_role = issuer.issue(
        incident_id=INCIDENT,
        playbook_id=playbook.id,
        target=TARGET,
        actions=["A01", "A02", "A03", "A04"],
        approved_by="responder",
        role="wrong-role",
        policy_version=playbook.policy_version,
        now=START,
    )
    with pytest.raises(AutomationError, match="role does not match"):
        execute_playbook(playbook, wrong_role, now=START, state_dir=tmp_path)
    wrong_policy = issuer.issue(
        incident_id=INCIDENT,
        playbook_id=playbook.id,
        target=TARGET,
        actions=["A01", "A02", "A03", "A04"],
        approved_by="responder",
        role=playbook.approval_role,
        policy_version="9.9",
        now=START,
    )
    with pytest.raises(AutomationError, match="policy version does not match"):
        execute_playbook(playbook, wrong_policy, now=START, state_dir=tmp_path)

    with pytest.raises(AutomationError, match="incident identity"):
        issuer.issue(
            incident_id="x",
            playbook_id=playbook.id,
            target=TARGET,
            actions=["A01"],
            approved_by="responder",
            role=playbook.approval_role,
            policy_version=playbook.policy_version,
            now=START,
        )
    with pytest.raises(AutomationError, match="playbook identity"):
        issuer.issue(
            incident_id=INCIDENT,
            playbook_id="bad",
            target=TARGET,
            actions=["A01"],
            approved_by="responder",
            role=playbook.approval_role,
            policy_version=playbook.policy_version,
            now=START,
        )
    with pytest.raises(AutomationError, match="policy version"):
        issuer.issue(
            incident_id=INCIDENT,
            playbook_id=playbook.id,
            target=TARGET,
            actions=["A01"],
            approved_by="responder",
            role=playbook.approval_role,
            policy_version="",
            now=START,
        )
    with pytest.raises(AutomationError, match="approval identifier"):
        issuer.issue(
            incident_id=INCIDENT,
            playbook_id=playbook.id,
            target=TARGET,
            actions=["A01"],
            approved_by="responder",
            role=playbook.approval_role,
            policy_version=playbook.policy_version,
            approval_id="short",
            now=START,
        )
    with pytest.raises(AutomationError, match="approval nonce"):
        issuer.issue(
            incident_id=INCIDENT,
            playbook_id=playbook.id,
            target=TARGET,
            actions=["A01"],
            approved_by="responder",
            role=playbook.approval_role,
            policy_version=playbook.policy_version,
            nonce="short",
            now=START,
        )
    with pytest.raises(AutomationError, match="target must contain exactly"):
        _issue(playbook, target={"type": "identity"})
    with pytest.raises(AutomationError, match="snake_case"):
        _issue(playbook, target={"type": "Bad", "id": "x"})
    with pytest.raises(AutomationError, match="non-empty string"):
        _issue(playbook, target={"type": "identity", "id": ""})


def test_replay_policy_and_dry_run_separation(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, now=START)
    claims = verify_approval(token, now=START)
    dry = execute_playbook(playbook, token, now=START, state_dir=tmp_path)
    assert dry["status"] == "planned"
    assert dry["state_mutated"] is False
    assert dry["actions"][0]["status"] == "planned"
    assert read_state(tmp_path)["used_approvals"] == {}
    assert (
        read_state(tmp_path)["resources"]["identity:analyst@example.test"]["state"]["disabled"]
        is False
    )
    assert execute_playbook(playbook, token, now=START, state_dir=tmp_path)["status"] == "planned"
    assert read_state(tmp_path)["used_approvals"] == {}

    applied = execute_playbook(playbook, token, dry_run=False, now=START, state_dir=tmp_path)
    assert applied["status"] == "completed"
    assert applied["state_mutated"] is True
    assert claims.approval_id in read_state(tmp_path)["used_approvals"]
    replay = execute_playbook(playbook, token, dry_run=False, now=START, state_dir=tmp_path)
    assert replay == applied
    completed_a01 = [
        event
        for event in _audit_events(tmp_path)
        if event["event"] == "playbook.action_completed" and event["action_id"] == "A01"
    ]
    assert len(completed_a01) == 1
    with pytest.raises(AutomationError, match="already consumed"):
        execute_playbook(playbook, token, dry_run=True, now=START, state_dir=tmp_path)

    duplicate_nonce = _issue(playbook, now=START, nonce=claims.nonce)
    with pytest.raises(AutomationError, match="nonce was already consumed"):
        execute_playbook(playbook, duplicate_nonce, dry_run=False, now=START, state_dir=tmp_path)


def test_resource_state_transitions_verification_and_compensation(tmp_path: Path) -> None:
    for action_type, spec in ACTION_SPECS.items():
        directory = tmp_path / action_type
        target_id = f"target-{action_type}"
        seed_resource(directory, spec.resource_type, target_id)
        state = read_state(directory)
        validate_state_payload(state)
        before = observe_resource(state, spec.resource_type, target_id)
        after = expected_transition(action_type, before)
        assert after != before
        verify_transition(action_type, before, after)
        mutated = dict(after)
        mutated["unexpected"] = True
        with pytest.raises(VerificationError, match="verification failed"):
            verify_transition(action_type, before, mutated)
        with pytest.raises(StateConflictError, match="state conflict"):
            expected_transition(action_type, after)
        if spec.reversible:
            assert spec.compensation_marker is None
            with pytest.raises(AutomationError, match="compensation semantics"):
                compensation_state(action_type, after)
        else:
            compensated = compensation_state(action_type, after)
            marker = str(spec.compensation_marker)
            assert compensated[marker] is True
            verify_compensation(action_type, after, compensated)
            bad = dict(compensated)
            bad[marker] = False
            with pytest.raises(VerificationError, match="compensation marker"):
                verify_compensation(action_type, after, bad)

    seed_dir = tmp_path / "schema-check"
    seed_target(seed_dir, "identity", "analyst@example.test")
    payload = read_state(seed_dir)
    schema = load_json(config.SCHEMAS_DIR / "response-state.schema.json")
    Draft202012Validator(schema).validate(payload)
    assert set(RESOURCE_TYPES).issubset(
        {record["type"] for record in payload["resources"].values()}
    )
    with pytest.raises(AutomationError, match="unknown synthetic resource type"):
        default_resource_state("unknown")
    with pytest.raises(AutomationError, match="unknown synthetic resource type"):
        seed_resource(seed_dir, "unknown", "x")
    with pytest.raises(StateConflictError, match="missing synthetic target resource"):
        observe_resource(payload, "identity", "missing")


def test_full_apply_audit_and_compensation_rollback(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, now=START)
    run = execute_playbook(playbook, token, dry_run=False, now=START, state_dir=tmp_path)
    assert run["status"] == "completed"
    assert run["verification"] == "verified"
    assert all(action["status"] == "completed" for action in run["actions"])
    assert all(action["verified"] is True for action in run["actions"])
    assert all(action["before"] and action["after"] for action in run["actions"])
    state = read_state(tmp_path)
    resources = {key: record["state"] for key, record in state["resources"].items()}
    assert resources["sessions:analyst@example.test"]["active_sessions"] == []
    assert resources["sessions:analyst@example.test"]["revocation_epoch"] == 1
    assert resources["identity:analyst@example.test"]["disabled"] is True
    assert resources["credential:analyst@example.test"]["secret_version"] == 2
    assert resources["credential:analyst@example.test"]["old_secret_valid"] is False
    assert resources["destination_policy:analyst@example.test"]["blocked"] is True

    events = _audit_events(tmp_path)
    completed = [event for event in events if event["event"] == "playbook.action_completed"]
    assert len(completed) == 4
    for event in completed:
        assert event["approval_id"] == run["approval_id"]
        assert event["approver"] == "responder"
        assert event["target"] == TARGET
        assert event["verified"] is True
        assert event["before"] and event["after"]
    assert any(event["event"] == "playbook.run_started" for event in events)
    assert any(event["event"] == "playbook.run_completed" for event in events)

    rolled = rollback_playbook(run["run_id"], now=START, state_dir=tmp_path)
    assert rolled["status"] == "compensation_required"
    assert rolled["rollback_status"] == "compensation_required"
    assert rolled["rollback_available"] is False
    rollback_statuses = {action["id"]: action["rollback_status"] for action in rolled["actions"]}
    assert rollback_statuses == {
        "A01": "compensation_required",
        "A02": "restored",
        "A03": "compensation_required",
        "A04": "restored",
    }
    after_rollback = {
        key: record["state"] for key, record in read_state(tmp_path)["resources"].items()
    }
    assert after_rollback["sessions:analyst@example.test"]["reauthentication_required"] is True
    assert after_rollback["identity:analyst@example.test"]["disabled"] is False
    assert (
        after_rollback["credential:analyst@example.test"]["replacement_credential_required"] is True
    )
    assert after_rollback["destination_policy:analyst@example.test"]["blocked"] is False
    events = _audit_events(tmp_path)
    assert any(event["event"] == "playbook.action_rolled_back" for event in events)
    assert any(event["event"] == "playbook.action_compensation_required" for event in events)
    repeated = rollback_playbook(
        run["run_id"], now=START + timedelta(seconds=1), state_dir=tmp_path
    )
    assert repeated["status"] == "compensation_required"
    assert any(event["event"] == "playbook.rollback_replay" for event in _audit_events(tmp_path))

    reversible_dir = tmp_path / "reversible"
    _seed(state_dir=reversible_dir)
    reversible = _issue(playbook, actions=["A02", "A04"], now=START)
    reversible_run = execute_playbook(
        playbook,
        reversible,
        actions=["A02", "A04"],
        dry_run=False,
        now=START,
        state_dir=reversible_dir,
    )
    assert reversible_run["status"] == "completed"
    restored = rollback_playbook(reversible_run["run_id"], now=START, state_dir=reversible_dir)
    assert restored["status"] == "rolled_back"
    assert restored["rollback_status"] == "restored"
    assert all(action["status"] == "rolled_back" for action in restored["actions"])
    final_state = {
        key: record["state"] for key, record in read_state(reversible_dir)["resources"].items()
    }
    assert final_state["identity:analyst@example.test"] == default_resource_state("identity")
    assert final_state["destination_policy:analyst@example.test"] == default_resource_state(
        "destination_policy"
    )
    assert rollback_playbook(reversible_run["run_id"], state_dir=reversible_dir)["status"] == (
        "rolled_back"
    )


def test_unapproved_transitions_missing_targets_and_dry_run_failures(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, now=START)
    before = read_state(tmp_path)
    with pytest.raises(AutomationError, match="action set does not match"):
        execute_playbook(
            playbook, token, actions=["A01", "A02"], dry_run=False, now=START, state_dir=tmp_path
        )
    assert read_state(tmp_path) == before

    missing_target = {"type": "identity", "id": "ghost@example.test"}
    missing_token = _issue(playbook, target=missing_target, now=START)
    failed = execute_playbook(playbook, missing_token, dry_run=False, now=START, state_dir=tmp_path)
    assert failed["status"] == "failed"
    assert failed["verification"] == "failed"
    assert failed["rollback_available"] is False
    assert failed["actions"][0]["status"] == "failed"
    assert "missing synthetic target resource" in failed["error"]
    assert "identity:ghost@example.test" not in read_state(tmp_path)["resources"]
    with pytest.raises(AutomationError, match="no applied actions"):
        rollback_playbook(failed["run_id"], state_dir=tmp_path)

    dry_token = _issue(playbook, target=missing_target, now=START, nonce="dryrunmissing1")
    dry_failed = execute_playbook(playbook, dry_token, now=START, state_dir=tmp_path)
    assert dry_failed["status"] == "failed"
    assert dry_failed["dry_run"] is True
    assert dry_failed["actions"][0]["status"] == "failed"
    assert "missing synthetic target resource" in dry_failed["error"]
    assert "dryrunmissing1" not in {
        entry["nonce"] for entry in read_state(tmp_path)["used_approvals"].values()
    }
    with pytest.raises(AutomationError, match="cannot roll back a dry-run"):
        rollback_playbook(dry_failed["run_id"], state_dir=tmp_path)


def test_verification_failure_and_partial_conflict_fail_closed(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, now=START)

    def corrupt_after_transition(phase: str, context: dict[str, Any]) -> None:
        if phase == "after_transition" and context["action_id"] == "A02":
            context["state"]["resources"][context["resource_key"]]["state"]["disabled"] = False

    failed = execute_playbook(
        playbook,
        token,
        dry_run=False,
        now=START,
        state_dir=tmp_path,
        hook=corrupt_after_transition,
    )
    assert failed["status"] == "partially_applied"
    assert failed["verification"] == "failed"
    assert failed["rollback_available"] is True
    assert "verification failed" in failed["error"]
    actions = {action["id"]: action for action in failed["actions"]}
    assert actions["A01"]["status"] == "completed"
    assert actions["A02"]["status"] == "verification_failed"
    assert actions["A02"]["verified"] is False
    assert actions["A03"]["status"] == "not_applied"
    assert actions["A04"]["status"] == "not_applied"
    assert any(
        event["event"] == "playbook.transition_verification_failed" and event["verified"] is False
        for event in _audit_events(tmp_path)
    )
    rolled = rollback_playbook(failed["run_id"], now=START, state_dir=tmp_path)
    assert rolled["status"] == "compensation_required"
    rollback_actions = {action["id"]: action for action in rolled["actions"]}
    assert rollback_actions["A02"]["rollback_status"] == "restored"
    assert rollback_actions["A01"]["rollback_status"] == "compensation_required"

    conflict_dir = tmp_path / "conflict"
    seed_target(
        conflict_dir,
        "identity",
        TARGET["id"],
        overrides={
            "identity": {
                "disabled": True,
                "mfa_enforced": True,
                "account_type": "synthetic",
            }
        },
    )
    conflict_token = _issue(playbook, now=START)
    partial = execute_playbook(
        playbook, conflict_token, dry_run=False, now=START, state_dir=conflict_dir
    )
    assert partial["status"] == "partially_applied"
    assert "already disabled" in partial["error"]
    partial_actions = {action["id"]: action for action in partial["actions"]}
    assert partial_actions["A01"]["status"] == "completed"
    assert partial_actions["A02"]["status"] == "failed"
    assert partial_actions["A03"]["status"] == "not_applied"
    assert partial_actions["A04"]["status"] == "not_applied"


def test_duplicate_and_concurrent_approvals_do_not_duplicate_transitions(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, now=START)
    barrier = threading.Barrier(2)

    def duplicate_run() -> dict[str, Any]:
        barrier.wait()
        return execute_playbook(playbook, token, dry_run=False, now=START, state_dir=tmp_path)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: duplicate_run(), range(2)))
    assert all(result["status"] == "completed" for result in results)
    assert results[0]["run_id"] == results[1]["run_id"]
    events = _audit_events(tmp_path)
    assert (
        len(
            [
                event
                for event in events
                if event["event"] == "playbook.action_completed" and event["action_id"] == "A01"
            ]
        )
        == 1
    )
    assert len(read_state(tmp_path)["used_approvals"]) == 1

    concurrent_dir = tmp_path / "concurrent"
    _seed(state_dir=concurrent_dir)
    token_one = _issue(playbook, actions=["A02"], now=START)
    token_two = _issue(playbook, actions=["A02"], now=START)
    barrier = threading.Barrier(2)

    def conflicting_run(active_token: dict[str, Any]) -> dict[str, Any]:
        barrier.wait()
        return execute_playbook(
            playbook,
            active_token,
            actions=["A02"],
            dry_run=False,
            now=START,
            state_dir=concurrent_dir,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        conflicting = list(pool.map(conflicting_run, (token_one, token_two)))
    assert sorted(result["status"] for result in conflicting) == ["completed", "failed"]
    assert (
        read_state(concurrent_dir)["resources"]["identity:analyst@example.test"]["state"][
            "disabled"
        ]
        is True
    )
    completed = [
        event
        for event in _audit_events(concurrent_dir)
        if event["event"] == "playbook.action_completed"
    ]
    assert len(completed) == 1


def test_approval_expires_during_execution(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, now=START, ttl_seconds=60)
    current = [START]

    def advance_clock(phase: str, context: dict[str, Any]) -> None:
        if phase == "after_persist" and context["action_id"] == "A01":
            current[0] = START + timedelta(seconds=120)

    run = execute_playbook(
        playbook,
        token,
        dry_run=False,
        clock=lambda: current[0],
        state_dir=tmp_path,
        hook=advance_clock,
    )
    assert run["status"] == "partially_applied"
    assert "expired during execution" in run["error"]
    actions = {action["id"]: action for action in run["actions"]}
    assert actions["A01"]["status"] == "completed"
    assert actions["A02"]["status"] == "not_applied"
    assert any(event["event"] == "playbook.run_failed" for event in _audit_events(tmp_path))
    assert (
        read_state(tmp_path)["resources"]["identity:analyst@example.test"]["state"]["disabled"]
        is False
    )


def test_interrupted_execution_recovery_requires_verified_state(tmp_path: Path) -> None:
    class SimulatedCrash(RuntimeError):
        pass

    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, actions=["A02"], now=START)
    claims = verify_approval(token, now=START)

    def crash(phase: str, context: dict[str, Any]) -> None:
        if phase == "after_persist":
            raise SimulatedCrash("simulated process interruption")

    with pytest.raises(SimulatedCrash):
        execute_playbook(
            playbook,
            token,
            actions=["A02"],
            dry_run=False,
            now=START,
            state_dir=tmp_path,
            hook=crash,
        )
    run_id = f"{playbook.id}-{claims.nonce}"
    interrupted = json.loads(run_path(run_id, tmp_path).read_text(encoding="utf-8"))
    assert interrupted["status"] == "running"
    assert interrupted["actions"][0]["status"] == "applied_unverified"
    recovered = recover_playbook_run(run_id, now=START, state_dir=tmp_path)
    assert recovered["status"] == "completed"
    assert recovered["verification"] == "verified"
    assert recovered["recovery_verified"] is True
    assert recovered["actions"][0]["verified"] is True
    assert recovered["actions"][0]["recovered_verified"] is True
    assert any(event["event"] == "playbook.recovered" for event in _audit_events(tmp_path))
    assert recover_playbook_run(run_id, now=START, state_dir=tmp_path) == recovered
    assert recover_incomplete_runs(state_dir=tmp_path, now=START) == []

    multi_dir = tmp_path / "multi"
    _seed(state_dir=multi_dir)
    multi_token = _issue(playbook, now=START)
    multi_claims = verify_approval(multi_token, now=START)

    def crash_second(phase: str, context: dict[str, Any]) -> None:
        if phase == "after_persist" and context["action_id"] == "A02":
            raise SimulatedCrash("interrupted after second action")

    with pytest.raises(SimulatedCrash):
        execute_playbook(
            playbook,
            multi_token,
            dry_run=False,
            now=START,
            state_dir=multi_dir,
            hook=crash_second,
        )
    recovered_all = recover_incomplete_runs(state_dir=multi_dir, now=START)
    assert len(recovered_all) == 1
    multi_run = recovered_all[0]
    assert multi_run["run_id"] == f"{playbook.id}-{multi_claims.nonce}"
    assert multi_run["status"] == "partially_applied"
    assert multi_run["recovery_verified"] is True
    assert multi_run["actions"][0]["status"] == "completed"
    assert multi_run["actions"][1]["recovered_verified"] is True
    assert multi_run["actions"][2]["status"] == "planned"

    corrupt_dir = tmp_path / "corrupt"
    _seed(state_dir=corrupt_dir)
    corrupt_token = _issue(playbook, actions=["A02"], now=START)
    corrupt_claims = verify_approval(corrupt_token, now=START)
    with pytest.raises(SimulatedCrash):
        execute_playbook(
            playbook,
            corrupt_token,
            actions=["A02"],
            dry_run=False,
            now=START,
            state_dir=corrupt_dir,
            hook=crash,
        )
    corrupt_run_id = f"{playbook.id}-{corrupt_claims.nonce}"
    with store_lock(corrupt_dir):
        state = load_state_unlocked(corrupt_dir)
        state["resources"]["identity:analyst@example.test"]["state"]["disabled"] = False
        save_state_unlocked(corrupt_dir, state)
    unverified = recover_playbook_run(corrupt_run_id, now=START, state_dir=corrupt_dir)
    assert unverified["status"] == "failed"
    assert unverified["recovery_verified"] is False
    assert "recovery verification failed" in unverified["error"]
    assert unverified["actions"][0]["recovery_verification_failed"] is True
    assert any(
        event["event"] == "playbook.recovery_verification_failed"
        for event in _audit_events(corrupt_dir)
    )
    with pytest.raises(AutomationError, match="dry-run runs cannot be recovered"):
        dry_token = _issue(playbook, now=START, nonce="recoverydry0001")
        dry = execute_playbook(playbook, dry_token, now=START, state_dir=corrupt_dir)
        recover_playbook_run(dry["run_id"], state_dir=corrupt_dir)
    with pytest.raises(AutomationError, match="unknown playbook run"):
        recover_playbook_run("missing", state_dir=corrupt_dir)
    assert recover_incomplete_runs(state_dir=tmp_path / "absent") == []


def test_rollback_conflicts_repeated_rollback_and_invalid_targets(tmp_path: Path) -> None:
    _seed(state_dir=tmp_path)
    playbook = _playbook()
    token = _issue(playbook, actions=["A04"], now=START)
    run = execute_playbook(
        playbook, token, actions=["A04"], dry_run=False, now=START, state_dir=tmp_path
    )
    assert run["status"] == "completed"
    with store_lock(tmp_path):
        state = load_state_unlocked(tmp_path)
        state["resources"]["destination_policy:analyst@example.test"]["state"]["blocked"] = False
        save_state_unlocked(tmp_path, state)
    conflicted = rollback_playbook(run["run_id"], now=START, state_dir=tmp_path)
    assert conflicted["status"] == "failed"
    assert conflicted["rollback_status"] == "failed"
    assert "state conflict during rollback" in conflicted["rollback_error"]
    assert conflicted["actions"][0]["rollback_status"] == "failed"
    assert any(event["event"] == "playbook.rollback_conflict" for event in _audit_events(tmp_path))
    assert rollback_playbook(run["run_id"], state_dir=tmp_path)["status"] == "failed"

    missing_dir = tmp_path / "missing"
    _seed(state_dir=missing_dir)
    missing_token = _issue(playbook, actions=["A02"], now=START)
    missing_run = execute_playbook(
        playbook, missing_token, actions=["A02"], dry_run=False, now=START, state_dir=missing_dir
    )
    with store_lock(missing_dir):
        state = load_state_unlocked(missing_dir)
        del state["resources"]["identity:analyst@example.test"]
        save_state_unlocked(missing_dir, state)
    invalid = rollback_playbook(missing_run["run_id"], now=START, state_dir=missing_dir)
    assert invalid["status"] == "failed"
    assert "invalid rollback target" in invalid["rollback_error"]
    with pytest.raises(AutomationError, match="unknown playbook run"):
        rollback_playbook("unknown", state_dir=missing_dir)
    assert inspect_state(missing_dir) == load_state_unlocked(missing_dir)


def test_approval_and_verifier_error_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(AutomationError, match="cannot read synthetic approval key"):
        load_synthetic_key(tmp_path)
    key_dir = tmp_path / "lab" / "keys"
    key_dir.mkdir(parents=True)
    (key_dir / "synthetic-approval.key").write_text("short", encoding="utf-8")
    with pytest.raises(AutomationError, match="at least 32 bytes"):
        load_synthetic_key(tmp_path)
    with pytest.raises(AutomationError, match="control characters or padding"):
        _issue(target={"type": "identity", "id": " padded "})
    with pytest.raises(AutomationError, match="non-empty approver identity"):
        _issue(approved_by="")
    issuer = ApprovalIssuer.from_lab()
    kwargs: dict[str, Any] = {
        "incident_id": INCIDENT,
        "playbook_id": "PB-001",
        "target": TARGET,
        "actions": ["A01"],
        "approved_by": "responder",
        "role": "identity-incident-commander",
        "policy_version": "1.0",
        "now": START,
    }
    with pytest.raises(AutomationError, match="non-empty approver role"):
        issuer.issue(**{**kwargs, "role": ""})
    with pytest.raises(AutomationError, match="invalid action identifier"):
        issuer.issue(**{**kwargs, "actions": ["bad"]})
    with pytest.raises(AutomationError, match="must not contain duplicates"):
        issuer.issue(**{**kwargs, "actions": ["A01", "A01"]})
    monkeypatch.setattr("edl.approvals.load_json", lambda path: [])
    with pytest.raises(AutomationError, match="approval schema must be an object"):
        from edl.approvals import load_approval_schema

        load_approval_schema()
    monkeypatch.undo()
    playbook = _playbook()
    token = _issue(playbook, now=START)
    raw = token["token"]
    head, body, signature = raw.split(".")
    wrong_header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": APPROVAL_KEY_ID}).encode())
        .decode()
        .rstrip("=")
    )
    with pytest.raises(AutomationError, match="algorithm is not allowed"):
        verify_approval(f"{wrong_header}.{body}.{signature}", now=START)
    wrong_kid_header = (
        base64.urlsafe_b64encode(json.dumps({"alg": APPROVAL_ALGORITHM, "kid": "other"}).encode())
        .decode()
        .rstrip("=")
    )
    with pytest.raises(AutomationError, match="unknown synthetic key"):
        verify_approval(f"{wrong_kid_header}.{body}.{signature}", now=START)
    with pytest.raises(AutomationError, match="header is invalid"):
        verify_approval("a.b.c", now=START)
    payload = jwt.decode(
        raw,
        load_synthetic_key(),
        algorithms=[APPROVAL_ALGORITHM],
        audience=APPROVAL_AUDIENCE,
        issuer=APPROVAL_ISSUER,
        options={"verify_exp": False, "verify_nbf": False, "verify_iat": False},
    )

    def encode(claims: dict[str, Any]) -> str:
        return jwt.encode(
            claims,
            load_synthetic_key(),
            algorithm=APPROVAL_ALGORITHM,
            headers={"kid": APPROVAL_KEY_ID},
        )

    with pytest.raises(AutomationError, match="audience is invalid"):
        verify_approval(encode({**payload, "aud": "other"}), now=START)
    with pytest.raises(AutomationError, match="issuer is invalid"):
        verify_approval(encode({**payload, "iss": "other"}), now=START)
    with pytest.raises(AutomationError, match="claims are invalid"):
        verify_approval(encode({**payload, "nonce": "short"}), now=START)
    with pytest.raises(AutomationError, match="issuance time is in the future"):
        verify_approval(
            encode(
                {
                    **payload,
                    "iat": int(START.timestamp()) + 30,
                    "nbf": int(START.timestamp()),
                    "exp": int(START.timestamp()) + 300,
                }
            ),
            now=START,
        )
    with pytest.raises(AutomationError, match="validity window is invalid"):
        verify_approval(
            encode(
                {
                    **payload,
                    "iat": int(START.timestamp()),
                    "nbf": int(START.timestamp()) - 10,
                }
            ),
            now=START,
        )
    with pytest.raises(AutomationError, match="verification key must be at least"):
        verify_approval(token, now=START, key=b"short")
    for broken in (
        {"token": raw, "token_type": "opaque"},
        {"token": 5},
    ):
        with pytest.raises(AutomationError):
            verify_approval(broken, now=START)
    with pytest.raises(AutomationError, match="string or envelope"):
        verify_approval([], now=START)  # type: ignore[arg-type]


def test_state_store_and_automation_edge_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_dir = tmp_path / "state"
    with store_lock(state_dir), store_lock(state_dir):
        pass
    with pytest.raises(AutomationError, match="non-empty string"):
        seed_resource(state_dir, "identity", "")
    with pytest.raises(AutomationError, match="target type and id"):
        seed_target(state_dir, "", "x")
    existing = seed_resource(state_dir, "identity", "x")
    assert seed_resource(state_dir, "identity", "x") == existing
    updated = seed_resource(state_dir, "identity", "x", state={"disabled": True}, overwrite=True)
    assert updated["state"] == {"disabled": True}
    with pytest.raises(AutomationError, match="unsupported simulated action type"):
        expected_transition("unsupported", {})
    with pytest.raises(StateConflictError, match="field 'disabled' must be bool"):
        expected_transition("disable_user", {"disabled": "yes"})
    with pytest.raises(StateConflictError, match="state is malformed"):
        observe_resource(
            {"resources": {"identity:x": {"type": "identity", "id": "x", "state": "bad"}}},
            "identity",
            "x",
        )
    with pytest.raises(AutomationError, match="response state is invalid"):
        validate_state_payload({"version": 1})
    bad_state = tmp_path / "bad"
    bad_state.mkdir()
    (bad_state / "state.json").write_text("{", encoding="utf-8")
    with pytest.raises(AutomationError, match="cannot read response state"):
        load_state_unlocked(bad_state)
    (bad_state / "state.json").write_text("[]", encoding="utf-8")
    with pytest.raises(AutomationError, match="response state must be an object"):
        load_state_unlocked(bad_state)
    assert not (tmp_path / "absent").exists()
    (tmp_path / "absent").mkdir()
    (tmp_path / "absent" / "audit.jsonl").write_text(
        json.dumps({"event": "x"}) + "\n", encoding="utf-8"
    )

    playbook = _playbook()
    seed_dir = tmp_path / "playbook-edge"
    _seed(state_dir=seed_dir)
    token = _issue(playbook, now=START)

    def run_with_actions(selected: Any) -> dict[str, Any]:
        return execute_playbook(
            playbook, token, actions=selected, dry_run=False, now=START, state_dir=seed_dir
        )

    with pytest.raises(AutomationError, match="at least one action is required"):
        run_with_actions([])
    with pytest.raises(AutomationError, match="not part of playbook"):
        run_with_actions(["A99"])
    with pytest.raises(AutomationError, match="must not contain duplicates"):
        run_with_actions(["A01", "A01"])

    replay_dir = tmp_path / "replay"
    _seed(state_dir=replay_dir)
    replay_token = _issue(playbook, now=START)
    replay_claims = verify_approval(replay_token, now=START)
    applied = execute_playbook(
        playbook, replay_token, dry_run=False, now=START, state_dir=replay_dir
    )
    run_path(applied["run_id"], replay_dir).unlink()
    with pytest.raises(AutomationError, match="run record is missing"):
        execute_playbook(playbook, replay_token, dry_run=False, now=START, state_dir=replay_dir)
    with store_lock(replay_dir):
        state = load_state_unlocked(replay_dir)
        state["used_approvals"][replay_claims.approval_id]["playbook_id"] = "PB-999"
        save_state_unlocked(replay_dir, state)
    with pytest.raises(AutomationError, match="replay does not match"):
        execute_playbook(playbook, replay_token, dry_run=False, now=START, state_dir=replay_dir)

    rollback_dir = tmp_path / "rollback-edge"
    _seed(state_dir=rollback_dir)
    rollback_token = _issue(playbook, actions=["A02"], now=START)
    rollback_run = execute_playbook(
        playbook,
        rollback_token,
        actions=["A02"],
        dry_run=False,
        now=START,
        state_dir=rollback_dir,
    )
    run_file = run_path(rollback_run["run_id"], rollback_dir)
    broken_run = json.loads(run_file.read_text(encoding="utf-8"))
    broken_run["actions"][0].pop("after")
    run_file.write_text(json.dumps(broken_run), encoding="utf-8")
    with pytest.raises(AutomationError, match="unknown playbook run"):
        rollback_playbook("missing", state_dir=rollback_dir)
    invalid = rollback_playbook(rollback_run["run_id"], now=START, state_dir=rollback_dir)
    assert invalid["status"] == "failed"
    assert "missing recorded before/after" in invalid["rollback_error"]

    recover_dir = tmp_path / "recover-edge"
    _seed(state_dir=recover_dir)
    recover_token = _issue(playbook, actions=["A02"], now=START)
    recover_claims = verify_approval(recover_token, now=START)
    recover_run = execute_playbook(
        playbook,
        recover_token,
        actions=["A02"],
        dry_run=False,
        now=START,
        state_dir=recover_dir,
    )
    recover_file = run_path(recover_run["run_id"], recover_dir)
    payload = json.loads(recover_file.read_text(encoding="utf-8"))
    payload["status"] = "running"
    payload["actions"][0]["status"] = "applied_unverified"
    payload["actions"][0].pop("before")
    recover_file.write_text(json.dumps(payload), encoding="utf-8")
    failed_recovery = recover_playbook_run(recover_run["run_id"], now=START, state_dir=recover_dir)
    assert failed_recovery["status"] == "failed"
    assert failed_recovery["recovery_verified"] is False
    assert "initial state" in failed_recovery["error"]
    assert recover_claims.approval_id

    edge_dir = tmp_path / "incomplete"
    edge_dir.mkdir()
    (edge_dir / "broken.json").write_text("{", encoding="utf-8")
    (edge_dir / "list.json").write_text("[]", encoding="utf-8")
    (edge_dir / "dry.json").write_text(
        json.dumps({"run_id": "dry", "dry_run": True, "status": "planned"}),
        encoding="utf-8",
    )
    assert recover_incomplete_runs(state_dir=edge_dir, now=START) == []

    # Direct playbook validation rejects a resource type mismatch at load time.
    playbook_dir = tmp_path / "playbooks"
    playbook_dir.mkdir()
    source_playbook = Path(playbook.path).read_text(encoding="utf-8")
    (playbook_dir / "bad.yaml").write_text(
        source_playbook.replace("resource_type: sessions", "resource_type: identity", 1),
        encoding="utf-8",
    )
    with pytest.raises(AutomationError, match="requires resource_type"):
        load_playbooks(tmp_path)
    assert playbook.path.is_file()
