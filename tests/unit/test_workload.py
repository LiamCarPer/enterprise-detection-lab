from __future__ import annotations

from edl.workload import PROFILE_SIZES, generate_workload, iter_workload, profile_for


def test_profiles_are_declared_without_generating_stress_data() -> None:
    assert PROFILE_SIZES == {
        "smoke": 10_000,
        "functional": 100_000,
        "benchmark": 1_000_000,
        "stress": 10_000_000,
    }
    profile = profile_for("smoke")
    first = list(iter_workload(profile, seed=7))[:100]
    second = list(iter_workload(profile, seed=7))[:100]
    assert [item.event_id for item in first] == [item.event_id for item in second]
    assert all(item.arrival_time >= item.event_time for item in first)


def test_smoke_manifest_reports_entities_and_independent_labels() -> None:
    events, manifest = generate_workload(profile_for("smoke"), seed=11)
    assert len(events) == 10_000
    assert manifest.generated_events == 10_000
    assert manifest.ordinary_events + manifest.admin_events + manifest.security_events == 10_000
    assert manifest.entity_counts["tenants"] == 3
    assert manifest.entity_counts["users"] == 150
    assert manifest.scenario_counts
    assert "label" not in events[0].payload
    assert "scenario_id" not in events[0].payload
