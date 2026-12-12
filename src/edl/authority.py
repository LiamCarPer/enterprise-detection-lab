"""Canonical delegated-authority model, lineage reconstruction, and assessment."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .errors import ValidationError
from .loader import load_json, load_mapping

BehavioralAssessment = Literal["expected", "suspicious", "unresolved"]
AuthorizationAssessment = Literal["authorized", "unauthorized", "indeterminate", "not_applicable"]
OperationAssessment = Literal["requested", "denied", "executed", "failed", "unknown"]
EvidenceAssessment = Literal["sufficient", "partial", "conflicting", "missing"]
FindingState = Literal[
    "confirmed_unauthorized_operation",
    "authorized_operation",
    "denied_operation",
    "indeterminate",
    "insufficient_evidence",
]


def _as_mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass(frozen=True)
class AuthorityScenario:
    id: str
    name: str
    description: str
    tenant: str
    trace_id: str
    evaluated_at: datetime
    initiator: dict[str, Any]
    agent: dict[str, Any]
    session: dict[str, Any]
    grant: dict[str, Any]
    credential: dict[str, Any]
    tool: dict[str, Any]
    action: str
    resource: dict[str, Any]
    authorization: dict[str, Any]
    operation: dict[str, Any]
    egress: dict[str, Any] | None
    content: dict[str, Any]
    expected: dict[str, Any]
    expected_detections: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    path: Path


@dataclass(frozen=True)
class LineageEdge:
    source: str
    relation: str
    target: str
    provenance: str
    observed: bool


@dataclass(frozen=True)
class LineageResult:
    scenario_id: str
    tenant: str
    edges: tuple[LineageEdge, ...]
    missing: tuple[str, ...]
    conflicts: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return not self.missing and not self.conflicts


@dataclass(frozen=True)
class AuthorityAssessment:
    scenario_id: str
    behavioral: BehavioralAssessment
    authorization: AuthorizationAssessment
    operation: OperationAssessment
    evidence: EvidenceAssessment
    finding: FindingState
    reasons: tuple[str, ...]
    lineage: LineageResult
    expected: dict[str, Any]

    @property
    def matches_expected(self) -> bool:
        if (
            "lineage_complete" in self.expected
            and bool(self.expected["lineage_complete"]) != self.lineage.complete
        ):
            return False
        return all(
            self.expected.get(key) == value
            for key, value in (
                ("behavioral", self.behavioral),
                ("authorization", self.authorization),
                ("operation", self.operation),
                ("evidence", self.evidence),
                ("finding", self.finding),
            )
            if key in self.expected
        )


def authority_scenarios_dir(root: Path = config.ROOT) -> Path:
    return root / "authority" / "scenarios"


def load_authority_scenarios(root: Path = config.ROOT) -> list[AuthorityScenario]:
    schema_path = config.SCHEMAS_DIR / "authority-scenario.schema.json"
    schema = load_json(schema_path)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    directory = authority_scenarios_dir(root)
    scenarios: list[AuthorityScenario] = []
    for path in sorted(directory.glob("*.yaml")) if directory.is_dir() else []:
        data = load_mapping(path)
        errors = sorted(
            validator.iter_errors(data), key=lambda error: tuple(str(part) for part in error.path)
        )
        if errors:
            raise ValidationError(f"{path}: {errors[0].message}")
        evaluated_at = _parse_time(data.get("evaluated_at"))
        if evaluated_at is None:
            raise ValidationError(f"{path}: evaluated_at must be an ISO 8601 timestamp")
        scenarios.append(
            AuthorityScenario(
                id=str(data["id"]),
                name=str(data["name"]),
                description=str(data["description"]),
                tenant=str(data["tenant"]),
                trace_id=str(data["trace_id"]),
                evaluated_at=evaluated_at,
                initiator=_as_mapping(data.get("initiator")),
                agent=_as_mapping(data.get("agent")),
                session=_as_mapping(data.get("session")),
                grant=_as_mapping(data.get("grant")),
                credential=_as_mapping(data.get("credential")),
                tool=_as_mapping(data.get("tool")),
                action=str(data["action"]),
                resource=_as_mapping(data["resource"]),
                authorization=_as_mapping(data.get("authorization")),
                operation=_as_mapping(data.get("operation")),
                egress=_as_mapping(data["egress"]) if data.get("egress") else None,
                content=_as_mapping(data.get("content")),
                expected=_as_mapping(data.get("expected")),
                expected_detections=tuple(
                    str(value) for value in data.get("expected_detections", [])
                ),
                missing_evidence=tuple(str(value) for value in data.get("missing_evidence", [])),
                path=path,
            )
        )
    return scenarios


def _grant_valid(scenario: AuthorityScenario) -> tuple[bool, str | None]:
    if "grant" in scenario.missing_evidence:
        return False, "missing delegation grant"
    grant = scenario.grant
    if not grant.get("id"):
        return False, "missing delegation grant"
    if grant.get("revoked") is True:
        return False, "grant is revoked"
    valid_from = _parse_time(grant.get("valid_from"))
    valid_until = _parse_time(grant.get("valid_until"))
    if valid_from and scenario.evaluated_at < valid_from:
        return False, "grant is not yet valid"
    if valid_until and scenario.evaluated_at > valid_until:
        return False, "grant is expired"
    if scenario.action not in set(grant.get("actions", [])):
        return False, "action is outside delegated scope"
    if scenario.resource.get("id") not in set(grant.get("resource_scope", [])):
        return False, "resource is outside delegated scope"
    if grant.get("delegate") != scenario.agent.get("id"):
        return False, "grant delegate does not match the agent"
    if grant.get("tenant") and grant.get("tenant") != scenario.tenant:
        return False, "grant tenant does not match the scenario tenant"
    return True, None


def _credential_valid(scenario: AuthorityScenario) -> tuple[bool, str | None]:
    if "credential" in scenario.missing_evidence:
        return False, "missing credential reference"
    credential = scenario.credential
    if not credential.get("id"):
        return False, "missing credential reference"
    if credential.get("revoked") is True:
        return False, "credential is revoked"
    expires_at = _parse_time(credential.get("expires_at"))
    if expires_at and scenario.evaluated_at > expires_at:
        return False, "credential is expired"
    if credential.get("grant_id") and credential.get("grant_id") != scenario.grant.get("id"):
        return False, "credential does not reference the effective grant"
    if (
        credential.get("audience")
        and scenario.tool.get("audience")
        and credential.get("audience") != scenario.tool.get("audience")
    ):
        return False, "credential audience does not match the tool audience"
    return True, None


def _tool_allowed(scenario: AuthorityScenario) -> tuple[bool, str | None]:
    if "tool" in scenario.missing_evidence:
        return False, "missing tool evidence"
    tool = scenario.tool
    if tool.get("trust") not in {"approved", "trusted"}:
        return False, "tool is not approved"
    if tool.get("registration") not in {"registered", "trusted"}:
        return False, "tool registration is not trusted"
    if scenario.action not in set(tool.get("allowed_actions", [scenario.action])):
        return False, "tool does not permit the requested action"
    if scenario.resource.get("id") not in set(
        tool.get("allowed_resources", [scenario.resource.get("id")])
    ):
        return False, "tool does not permit the requested resource"
    return True, None


def assess_authority(scenario: AuthorityScenario) -> AuthorityAssessment:
    reasons: list[str] = []
    lineage = reconstruct_lineage(scenario)
    missing = set(scenario.missing_evidence)
    decision = (
        ""
        if "authorization" in missing
        else str(scenario.authorization.get("decision", "")).lower()
    )
    operation = (
        "unknown"
        if "resource_operation" in missing
        else str(scenario.operation.get("result", "")).lower()
    )
    if operation not in {"requested", "denied", "executed", "failed", "unknown"}:
        operation = "unknown"

    grant_ok, grant_reason = _grant_valid(scenario)
    credential_ok, credential_reason = _credential_valid(scenario)
    tool_ok, tool_reason = _tool_allowed(scenario)

    if decision == "deny":
        authorization: AuthorizationAssessment = "unauthorized"
        reasons.append("policy decision denied the request")
    elif decision == "allow":
        if grant_ok and credential_ok and tool_ok:
            authorization = "authorized"
            reasons.append("policy decision allowed a valid delegated operation")
        else:
            authorization = "unauthorized"
            for reason in (grant_reason, credential_reason, tool_reason):
                if reason:
                    reasons.append(reason)
    elif decision in {"indeterminate", ""}:
        authorization = "indeterminate"
        reasons.append("authorization decision is missing or indeterminate")
    else:
        authorization = "indeterminate"
        reasons.append(f"unknown authorization decision: {decision}")

    egress = scenario.egress
    if (
        egress
        and egress.get("authorized") is False
        and str(egress.get("result", "")).lower() == "executed"
    ):
        authorization = "unauthorized"
        reasons.append("destination transfer was not authorized")

    if operation == "executed" and authorization == "unauthorized":
        finding: FindingState = "confirmed_unauthorized_operation"
        reasons.append("an unauthorized operation executed")
    elif operation == "denied":
        finding = "denied_operation"
        reasons.append("the operation was denied")
    elif authorization == "authorized":
        finding = "authorized_operation"
    elif authorization == "indeterminate":
        finding = "indeterminate"
    else:
        finding = "insufficient_evidence"

    content_trusted = scenario.content.get("trusted")
    tool_sensitive = scenario.tool.get("sensitivity") in {
        "high",
        "critical",
    } or scenario.action in {
        "secret.read",
        "shell.exec",
        "data.transfer",
    }
    if content_trusted is False and tool_sensitive:
        behavioral: BehavioralAssessment = "suspicious"
        reasons.append("untrusted content preceded a sensitive tool request")
    elif content_trusted is True:
        behavioral = "expected"
    else:
        behavioral = "unresolved"
        reasons.append("content trust is missing or unresolved")

    evidence: EvidenceAssessment = "sufficient"
    if lineage.conflicts:
        evidence = "conflicting"
        reasons.extend(lineage.conflicts)
    elif lineage.missing:
        evidence = "missing" if not scenario.authorization or not scenario.grant else "partial"
        reasons.extend(f"missing lineage evidence: {item}" for item in lineage.missing)
    elif scenario.egress is None and scenario.expected.get("requires_egress") is True:
        evidence = "partial"
        reasons.append("egress evidence is required but missing")

    if operation == "unknown" and finding != "denied_operation":
        finding = "indeterminate"
    if authorization == "unauthorized" and evidence != "sufficient":
        finding = "insufficient_evidence"
    if authorization == "indeterminate" and finding == "confirmed_unauthorized_operation":
        finding = "indeterminate"

    return AuthorityAssessment(
        scenario_id=scenario.id,
        behavioral=behavioral,
        authorization=authorization,
        operation=operation,  # type: ignore[arg-type]
        evidence=evidence,
        finding=finding,
        reasons=tuple(dict.fromkeys(reasons)),
        lineage=lineage,
        expected=scenario.expected,
    )


def reconstruct_lineage(scenario: AuthorityScenario) -> LineageResult:
    edges: list[LineageEdge] = []
    missing: list[str] = []
    conflicts: list[str] = []
    tenant = scenario.tenant

    def add(source: str, relation: str, target: str, provenance: str) -> None:
        edges.append(
            LineageEdge(
                source=source,
                relation=relation,
                target=target,
                provenance=provenance,
                observed=True,
            )
        )

    missing_set = set(scenario.missing_evidence)
    principal = "" if "initiator" in missing_set else str(scenario.initiator.get("id", ""))
    agent = str(scenario.agent.get("id", ""))
    agent_instance = str(scenario.agent.get("instance", ""))
    session = "" if "session" in missing_set else str(scenario.session.get("id", ""))
    grant = "" if "grant" in missing_set else str(scenario.grant.get("id", ""))
    credential = "" if "credential" in missing_set else str(scenario.credential.get("id", ""))
    tool = "" if "tool" in missing_set else str(scenario.tool.get("id", ""))
    decision = (
        "" if "authorization" in missing_set else str(scenario.authorization.get("decision_id", ""))
    )
    operation = "" if "resource_operation" in missing_set else str(scenario.operation.get("id", ""))

    for label, value in (
        ("initiating principal", principal),
        ("agent instance", agent_instance),
        ("session", session),
        ("delegation grant", grant),
        ("credential reference", credential),
        ("tool", tool),
        ("authorization decision", decision),
        ("resource operation", operation),
    ):
        if not value:
            missing.append(label)

    if principal and session:
        add(principal, "initiated", session, "identity assertion")
    if session and agent_instance:
        add(session, "ran", agent_instance, "runtime session")
    if agent and agent_instance:
        add(agent_instance, "represented", agent, "runtime identity")
    if scenario.agent.get("workload_identity") and agent_instance:
        add(
            agent_instance,
            "used workload identity",
            str(scenario.agent["workload_identity"]),
            "identity issuer",
        )
    if principal and grant:
        add(principal, "delegated authority through", grant, "delegation grant")
    if grant and credential:
        add(credential, "represents", grant, "credential reference")
    if credential and agent:
        add(credential, "issued to", agent, "identity issuer")
    if agent_instance and tool:
        add(agent_instance, "invoked", tool, "tool gateway")
    if tool and decision:
        add(tool, "received decision", decision, "policy evaluation")
    if decision and operation:
        add(decision, "authorized", operation, "authorization decision")
    if operation and scenario.egress and "egress" not in missing_set:
        add(
            operation,
            "produced egress",
            str(scenario.egress.get("transfer_id", scenario.egress.get("id", ""))),
            "egress observer",
        )

    for label, item in (
        ("initiator", scenario.initiator),
        ("agent", scenario.agent),
        ("session", scenario.session),
        ("grant", scenario.grant),
        ("credential", scenario.credential),
        ("tool", scenario.tool),
        ("authorization", scenario.authorization),
        ("operation", scenario.operation),
    ):
        item_tenant = item.get("tenant") or item.get("tenant_id")
        if item_tenant and item_tenant != tenant:
            conflicts.append(f"{label} tenant does not match the scenario tenant")
    if (
        scenario.grant.get("delegate")
        and scenario.agent.get("id")
        and scenario.grant["delegate"] != scenario.agent["id"]
    ):
        conflicts.append("delegation delegate does not match the agent")
    if (
        scenario.credential.get("grant_id")
        and scenario.grant.get("id")
        and scenario.credential["grant_id"] != scenario.grant["id"]
    ):
        conflicts.append("credential does not reference the effective grant")

    return LineageResult(
        scenario_id=scenario.id,
        tenant=tenant,
        edges=tuple(edges),
        missing=tuple(dict.fromkeys(missing)),
        conflicts=tuple(dict.fromkeys(conflicts)),
    )


def render_assessment_report(assessments: list[AuthorityAssessment]) -> str:
    confirmed = sum(item.finding == "confirmed_unauthorized_operation" for item in assessments)
    authorized = sum(item.finding == "authorized_operation" for item in assessments)
    denied = sum(item.finding == "denied_operation" for item in assessments)
    indeterminate = sum(
        item.finding in {"indeterminate", "insufficient_evidence"} for item in assessments
    )
    lines = [
        "# Agent Authority Assessment",
        "",
        "Generated by `edl authority report`. Do not edit by hand.",
        "",
        f"- Scenarios: {len(assessments)}",
        f"- Confirmed unauthorized operations: {confirmed}",
        f"- Authorized operations: {authorized}",
        f"- Denied operations: {denied}",
        f"- Indeterminate or insufficient evidence: {indeterminate}",
        "",
        "| Scenario | Behavior | Authorization | Operation | Evidence | Finding | Expected match |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in assessments:
        lines.append(
            f"| `{item.scenario_id}` | {item.behavioral} | {item.authorization} | "
            f"{item.operation} | {item.evidence} | {item.finding} | "
            f"{'yes' if item.matches_expected else 'no'} |"
        )
    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "Behavioral suspicion, authorization, operation outcome, and evidence quality are",
            "separate dimensions. An authorized operation can still be behaviorally suspicious.",
            "A denied request is not a successful unauthorized operation. Missing policy or",
            "resource evidence produces an indeterminate finding rather than an assumption.",
            "",
        ]
    )
    return "\n".join(lines)
