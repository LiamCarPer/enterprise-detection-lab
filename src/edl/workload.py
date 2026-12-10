"""Seeded, entity-aware workload generation for streaming evaluation."""

from __future__ import annotations

import random
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PROFILE_SIZES = {
    "smoke": 10_000,
    "functional": 100_000,
    "benchmark": 1_000_000,
    "stress": 10_000_000,
}


@dataclass(frozen=True)
class WorkloadProfile:
    name: str
    events: int
    tenants: int = 3
    users_per_tenant: int = 50
    hosts_per_tenant: int = 20
    agents_per_tenant: int = 10
    applications_per_tenant: int = 20
    security_rate: float = 0.03
    admin_rate: float = 0.07
    duplicate_rate: float = 0.01
    invalid_rate: float = 0.005
    late_rate: float = 0.01
    allowed_lateness_seconds: int = 300
    start: datetime = datetime(2026, 12, 1, tzinfo=UTC)
    duration_seconds: int = 86_400


@dataclass(frozen=True)
class WorkloadEvent:
    event_id: str
    event_time: datetime
    arrival_time: datetime
    source: str
    event_class: str
    tenant_id: str
    entity_id: str
    payload: dict[str, object]
    label: str | None = None
    scenario_id: str | None = None


@dataclass(frozen=True)
class WorkloadManifest:
    profile: str
    seed: int
    target_events: int
    generated_events: int
    ordinary_events: int
    admin_events: int
    security_events: int
    duplicate_events: int
    invalid_events: int
    late_events: int
    entity_counts: dict[str, int]
    scenario_counts: dict[str, int]
    ground_truth_ids: tuple[str, ...]


def profile_for(name: str) -> WorkloadProfile:
    if name not in PROFILE_SIZES:
        raise ValueError(f"Unknown workload profile: {name}")
    return WorkloadProfile(name=name, events=PROFILE_SIZES[name])


def _entity_counts(profile: WorkloadProfile) -> dict[str, int]:
    return {
        "tenants": profile.tenants,
        "users": profile.tenants * profile.users_per_tenant,
        "hosts": profile.tenants * profile.hosts_per_tenant,
        "agents": profile.tenants * profile.agents_per_tenant,
        "applications": profile.tenants * profile.applications_per_tenant,
    }


def iter_workload(
    profile: WorkloadProfile,
    *,
    seed: int = 20261201,
) -> Iterator[WorkloadEvent]:
    """Yield a deterministic mixed workload in arrival order.

    The security label and scenario are metadata on the envelope, never inside
    the event payload consumed by a detector.
    """
    rng = random.Random(seed)
    tenants = [f"tenant-{index:02d}" for index in range(1, profile.tenants + 1)]
    users = [
        f"user-{tenant}-{index:03d}"
        for tenant in tenants
        for index in range(1, profile.users_per_tenant + 1)
    ]
    hosts = [
        f"host-{tenant}-{index:02d}"
        for tenant in tenants
        for index in range(1, profile.hosts_per_tenant + 1)
    ]
    agents = [
        f"agent-{tenant}-{index:02d}"
        for tenant in tenants
        for index in range(1, profile.agents_per_tenant + 1)
    ]
    applications = [
        f"app-{tenant}-{index:02d}"
        for tenant in tenants
        for index in range(1, profile.applications_per_tenant + 1)
    ]
    raw: list[WorkloadEvent] = []
    for index in range(profile.events):
        tenant = tenants[index % len(tenants)]
        user = rng.choice(users)
        host = rng.choice(hosts)
        agent = rng.choice(agents)
        application = rng.choice(applications)
        event_time = profile.start + timedelta(seconds=rng.randrange(profile.duration_seconds))
        roll = rng.random()
        label = None
        scenario = None
        payload: dict[str, object] = {}
        if roll < profile.security_rate:
            label = "security"
            scenario = rng.choice(
                ["risky_signin", "oauth_consent", "agent_unauthorized", "external_transfer"]
            )
            if scenario == "risky_signin":
                source, event_class = "entra-signin", "sign_in"
                payload = {
                    "user": user,
                    "tenant_id": tenant,
                    "risk_level": "high",
                    "result": "success",
                    "src_ip": f"203.0.113.{rng.randrange(1, 255)}",
                }
            elif scenario == "oauth_consent":
                source, event_class = "entra-audit", "audit"
                payload = {
                    "user": user,
                    "tenant_id": tenant,
                    "app_identity": application,
                    "approved_app": False,
                    "sensitive_scope": True,
                    "offline_access": True,
                    "result": "success",
                }
            elif scenario == "agent_unauthorized":
                source, event_class = "agent-policy", "authorization_decision"
                payload = {
                    "tenant_id": tenant,
                    "agent_id": agent,
                    "decision": "allow",
                    "policy_version": "policy-3",
                    "trace_id": f"trace-{index:08d}",
                }
            else:
                source, event_class = "agent-egress", "egress_operation"
                payload = {
                    "tenant_id": tenant,
                    "agent_id": agent,
                    "destination": "external-sink",
                    "destination_external": True,
                    "data_sensitivity": "high",
                    "result": "executed",
                    "trace_id": f"trace-{index:08d}",
                }
        elif roll < profile.security_rate + profile.admin_rate:
            label = "admin"
            source, event_class = "entra-audit", "audit"
            payload = {
                "user": user,
                "tenant_id": tenant,
                "app_identity": application,
                "approved_app": True,
                "result": "success",
            }
        else:
            label = "ordinary"
            choice = rng.randrange(5)
            if choice == 0:
                source, event_class = "entra-signin", "sign_in"
                payload = {
                    "user": user,
                    "tenant_id": tenant,
                    "risk_level": "none",
                    "result": "success",
                }
            elif choice == 1:
                source, event_class = "sysmon", "process"
                payload = {
                    "host": host,
                    "user": user,
                    "tenant_id": tenant,
                    "process": {"name": "svchost.exe", "id": rng.randrange(1000, 9999)},
                }
            elif choice == 2:
                source, event_class = "aws-cloudtrail", "api"
                payload = {
                    "user": user,
                    "tenant_id": tenant,
                    "action": "DescribeInstances",
                    "result": "success",
                }
            elif choice == 3:
                source, event_class = "agent-tool-gateway", "tool_request"
                payload = {
                    "tenant_id": tenant,
                    "agent_id": agent,
                    "tool_id": "tool-file-read",
                    "action": "file.read",
                    "resource_id": "document:public",
                    "trace_id": f"trace-{index:08d}",
                }
            else:
                source, event_class = "m365-audit", "mail_access"
                payload = {
                    "user": user,
                    "tenant_id": tenant,
                    "mailbox": user,
                    "action": "MailItemsAccessed",
                    "result": "success",
                }
        event_id = f"{source}-{index:010d}-{rng.randrange(1_000_000):06d}"
        arrival_delay = rng.randrange(0, 90)
        if rng.random() < profile.late_rate:
            arrival_delay += profile.allowed_lateness_seconds + rng.randrange(1, 600)
        arrival_time = event_time + timedelta(seconds=arrival_delay)
        raw.append(
            WorkloadEvent(
                event_id=event_id,
                event_time=event_time,
                arrival_time=arrival_time,
                source=source,
                event_class=event_class,
                tenant_id=tenant,
                entity_id=user,
                payload=payload,
                label=label,
                scenario_id=scenario,
            )
        )
    raw.sort(key=lambda event: (event.arrival_time, event.event_id))
    yield from raw


def generate_workload(
    profile: WorkloadProfile,
    *,
    seed: int = 20261201,
) -> tuple[list[WorkloadEvent], WorkloadManifest]:
    events = list(iter_workload(profile, seed=seed))
    ordinary = sum(event.label == "ordinary" for event in events)
    admin = sum(event.label == "admin" for event in events)
    security = sum(event.label == "security" for event in events)
    scenario_counts: dict[str, int] = {}
    for event in events:
        if event.scenario_id:
            scenario_counts[event.scenario_id] = scenario_counts.get(event.scenario_id, 0) + 1
    manifest = WorkloadManifest(
        profile=profile.name,
        seed=seed,
        target_events=profile.events,
        generated_events=len(events),
        ordinary_events=ordinary,
        admin_events=admin,
        security_events=security,
        duplicate_events=0,
        invalid_events=0,
        late_events=0,
        entity_counts=_entity_counts(profile),
        scenario_counts=scenario_counts,
        ground_truth_ids=tuple(event.event_id for event in events if event.scenario_id is not None),
    )
    return events, manifest
