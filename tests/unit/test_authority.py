from __future__ import annotations

from edl.authority import (
    assess_authority,
    load_authority_scenarios,
    reconstruct_lineage,
)
from edl.authority_eval import evaluate_authority
from edl.authority_lab import build_authority_events


def test_authority_scenarios_match_declared_ground_truth() -> None:
    scenarios = load_authority_scenarios()
    assert len(scenarios) == 10
    for scenario in scenarios:
        assessment = assess_authority(scenario)
        assert assessment.matches_expected, scenario.id


def test_authorized_and_denied_outcomes_are_distinct() -> None:
    scenarios = {scenario.id: scenario for scenario in load_authority_scenarios()}
    authorized = assess_authority(scenarios["AUTH-001"])
    denied = assess_authority(scenarios["AUTH-002"])
    assert authorized.finding == "authorized_operation"
    assert denied.finding == "denied_operation"
    assert denied.operation == "denied"


def test_unauthorized_and_incomplete_outcomes() -> None:
    scenarios = {scenario.id: scenario for scenario in load_authority_scenarios()}
    unauthorized = assess_authority(scenarios["AUTH-003"])
    missing = assess_authority(scenarios["AUTH-007"])
    conflicting = assess_authority(scenarios["AUTH-006"])
    cross_tenant = assess_authority(scenarios["AUTH-010"])
    assert unauthorized.finding == "confirmed_unauthorized_operation"
    assert missing.finding == "indeterminate"
    assert missing.evidence == "partial"
    assert conflicting.evidence == "conflicting"
    assert conflicting.finding == "insufficient_evidence"
    assert cross_tenant.lineage.conflicts
    assert cross_tenant.finding == "insufficient_evidence"


def test_lineage_reconstruction_and_event_producers() -> None:
    scenario = load_authority_scenarios()[0]
    lineage = reconstruct_lineage(scenario)
    assert lineage.complete
    assert any(edge.relation == "delegated authority through" for edge in lineage.edges)
    events = build_authority_events(scenario)
    assert len(events.events) == 6
    assert {event.source for event in events.events} == {
        "agent-identity",
        "agent-tool-gateway",
        "agent-policy",
        "agent-resource",
    }
    assert all(event.document["tenant_id"] == "tenant-a" for event in events.events)


def test_authority_evaluation_is_execution_backed() -> None:
    result = evaluate_authority()
    assert result.scenarios == 10
    assert result.authorization_correct == 10
    assert result.operation_correct == 10
    assert result.evidence_correct == 10
    assert result.finding_correct == 10
    assert result.false_confirmations == 0
    assert result.cross_tenant_false_joins == 0
    assert result.true_positives == 3
    assert result.false_positives == 0


def test_authority_enriched_findings_separate_behavior_from_authorization() -> None:
    from edl.authority_findings import build_authority_findings

    findings = {item.scenario_id: item for item in build_authority_findings()}
    assert findings["AUTH-003"].behavioral == "suspicious"
    assert findings["AUTH-003"].finding == "confirmed_unauthorized_operation"
    assert findings["AUTH-004"].behavioral == "suspicious"
    assert findings["AUTH-004"].authorization == "authorized"
    assert findings["AUTH-004"].finding == "authorized_operation"
    assert findings["AUTH-002"].finding == "denied_operation"
    assert findings["AUTH-007"].finding == "indeterminate"
    assert findings["AUTH-006"].finding == "insufficient_evidence"
    assert all(item.detection_id for item in findings.values())
