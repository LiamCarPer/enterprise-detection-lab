"""Deterministic local authority-lab event production."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import config
from .authority import AuthorityScenario
from .ingest import CanonicalEvent, OpenSearchClient, normalize_event
from .telemetry import load_sources


@dataclass(frozen=True)
class AuthorityEventSet:
    scenario_id: str
    events: tuple[CanonicalEvent, ...]


def _ts(base: datetime, seconds: int) -> str:
    return (base + timedelta(seconds=seconds)).astimezone(UTC).isoformat().replace("+00:00", "Z")


def scenario_raw_events(scenario: AuthorityScenario) -> list[tuple[str, dict[str, Any]]]:
    """Return independent producer events for one authority scenario."""
    base = scenario.evaluated_at
    events: list[tuple[str, dict[str, Any]]] = []
    events.append(
        (
            "agent-identity",
            {
                "event_id": f"{scenario.id}-identity",
                "timestamp": _ts(base, 0),
                "event_class": "identity_assertion",
                "tenant_id": scenario.tenant,
                "principal_id": scenario.initiator.get("id"),
                "principal_type": scenario.initiator.get("type"),
                "agent_id": scenario.agent.get("id"),
                "agent_instance": scenario.agent.get("instance"),
                "workload_identity": scenario.agent.get("workload_identity"),
                "session_id": scenario.session.get("id"),
                "trace_id": scenario.trace_id,
                "producer": "identity-issuer",
            },
        )
    )
    events.append(
        (
            "agent-identity",
            {
                "event_id": f"{scenario.id}-grant",
                "timestamp": _ts(base, 0),
                "event_class": "delegation_grant",
                "tenant_id": scenario.tenant,
                "principal_id": scenario.initiator.get("id"),
                "agent_id": scenario.agent.get("id"),
                "session_id": scenario.session.get("id"),
                "trace_id": scenario.trace_id,
                "grant_id": scenario.grant.get("id"),
                "issuer": scenario.grant.get("issuer"),
                "delegator": scenario.grant.get("delegator"),
                "delegate": scenario.grant.get("delegate"),
                "actions": scenario.grant.get("actions"),
                "resource_scope": scenario.grant.get("resource_scope"),
                "audience": scenario.grant.get("audience"),
                "valid_from": scenario.grant.get("valid_from"),
                "valid_until": scenario.grant.get("valid_until"),
                "revoked": scenario.grant.get("revoked"),
                "policy_version": scenario.grant.get("policy_version"),
                "producer": "identity-issuer",
            },
        )
    )
    events.append(
        (
            "agent-identity",
            {
                "event_id": f"{scenario.id}-credential",
                "timestamp": _ts(base, 0),
                "event_class": "credential_issue",
                "tenant_id": scenario.tenant,
                "principal_id": scenario.agent.get("id"),
                "agent_id": scenario.agent.get("id"),
                "session_id": scenario.session.get("id"),
                "trace_id": scenario.trace_id,
                "credential_id": scenario.credential.get("id"),
                "issuer": scenario.credential.get("issuer"),
                "audience": scenario.credential.get("audience"),
                "scopes": scenario.credential.get("scopes"),
                "issued_at": scenario.credential.get("issued_at"),
                "expires_at": scenario.credential.get("expires_at"),
                "grant_id": scenario.credential.get("grant_id"),
                "revoked": scenario.credential.get("revoked"),
                "producer": "identity-issuer",
            },
        )
    )
    events.append(
        (
            "agent-tool-gateway",
            {
                "event_id": f"{scenario.id}-tool",
                "timestamp": _ts(base, 1),
                "event_class": "tool_request",
                "tenant_id": scenario.tenant,
                "trace_id": scenario.trace_id,
                "session_id": scenario.session.get("id"),
                "agent_id": scenario.agent.get("id"),
                "tool_id": scenario.tool.get("id"),
                "tool_provider": scenario.tool.get("provider"),
                "tool_version": scenario.tool.get("version"),
                "registration": scenario.tool.get("registration"),
                "schema_digest": scenario.tool.get("schema_digest"),
                "trust": scenario.tool.get("trust"),
                "sensitivity": scenario.tool.get("sensitivity"),
                "action": scenario.action,
                "resource_id": scenario.resource.get("id"),
                "producer": "tool-gateway",
            },
        )
    )
    events.append(
        (
            "agent-policy",
            {
                "event_id": f"{scenario.id}-decision",
                "timestamp": _ts(base, 2),
                "event_class": "authorization_decision",
                "tenant_id": scenario.tenant,
                "trace_id": scenario.trace_id,
                "session_id": scenario.session.get("id"),
                "agent_id": scenario.agent.get("id"),
                "decision_id": scenario.authorization.get("decision_id"),
                "decision": scenario.authorization.get("decision"),
                "policy_version": scenario.authorization.get("policy_version"),
                "reason": scenario.authorization.get("reason"),
                "action": scenario.action,
                "resource_id": scenario.resource.get("id"),
                "grant_id": scenario.grant.get("id"),
                "producer": "policy-engine",
            },
        )
    )
    events.append(
        (
            "agent-resource",
            {
                "event_id": f"{scenario.id}-operation",
                "timestamp": _ts(base, 3),
                "event_class": "resource_operation",
                "tenant_id": scenario.tenant,
                "trace_id": scenario.trace_id,
                "session_id": scenario.session.get("id"),
                "agent_id": scenario.agent.get("id"),
                "operation_id": scenario.operation.get("id"),
                "resource_id": scenario.resource.get("id"),
                "resource_classification": scenario.resource.get("classification"),
                "action": scenario.action,
                "result": scenario.operation.get("result"),
                "producer": "resource-service",
            },
        )
    )
    if scenario.egress:
        events.append(
            (
                "agent-egress",
                {
                    "event_id": f"{scenario.id}-egress",
                    "timestamp": _ts(base, 4),
                    "event_class": "egress_operation",
                    "tenant_id": scenario.tenant,
                    "trace_id": scenario.trace_id,
                    "session_id": scenario.session.get("id"),
                    "agent_id": scenario.agent.get("id"),
                    "transfer_id": scenario.egress.get("id"),
                    "operation_id": scenario.operation.get("id"),
                    "destination": scenario.egress.get("destination"),
                    "destination_external": scenario.egress.get("destination_external"),
                    "data_sensitivity": scenario.egress.get("data_sensitivity"),
                    "authorized": scenario.egress.get("authorized"),
                    "result": scenario.egress.get("result"),
                    "producer": "egress-observer",
                },
            )
        )
    return events


def build_authority_events(
    scenario: AuthorityScenario,
    root: Path = config.ROOT,
) -> AuthorityEventSet:
    sources = {source.id: source for source in load_sources(root)}
    normalized: list[CanonicalEvent] = []
    now = datetime.now(UTC)
    for source_id, raw in scenario_raw_events(scenario):
        source = sources.get(source_id)
        if source is None:
            raise ValueError(f"Authority source is not loaded: {source_id}")
        normalized.append(normalize_event(source, raw, ingest_time=now))
    return AuthorityEventSet(scenario_id=scenario.id, events=tuple(normalized))


def write_authority_events(
    scenario: AuthorityScenario,
    *,
    root: Path = config.ROOT,
    client: OpenSearchClient | None = None,
) -> tuple[str, AuthorityEventSet]:
    event_set = build_authority_events(scenario, root)
    active = client or OpenSearchClient()
    index = f"edl-events-authority-{scenario.id.lower()}-{uuid4().hex[:8]}"
    try:
        active.bulk(
            index,
            [(event.dedup_id, event.document) for event in event_set.events],
            refresh=True,
        )
    finally:
        if client is None:
            active.close()
    return index, event_set
