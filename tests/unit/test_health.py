from __future__ import annotations

from edl.health import HealthObservation, default_observations, evaluate_detection_health


def test_health_states_reasons_and_retired_exclusion() -> None:
    healthy = evaluate_detection_health()
    assert all(item.state == "healthy" for item in healthy.detections)
    assert len(healthy.detections) == 55

    base = default_observations()
    degraded_observations = dict(base)
    degraded_observations["ai-agent-runtime"] = HealthObservation(
        "ai-agent-runtime", freshness_seconds=1_200
    )
    degraded = evaluate_detection_health(observations=degraded_observations)
    blind_observations = dict(base)
    blind_observations["ai-agent-runtime"] = HealthObservation("ai-agent-runtime", available=False)
    blind = evaluate_detection_health(observations=blind_observations)
    unknown = evaluate_detection_health(observations={})
    assert any(item.state == "degraded" for item in degraded.detections)
    assert any(item.state == "blind" for item in blind.detections)
    assert all(item.state == "unknown" for item in unknown.detections)

    missing = evaluate_detection_health(
        observations={
            "ai-agent-runtime": HealthObservation("ai-agent-runtime", missing_fields=("event_id",))
        }
    )
    assert any(item.state == "blind" for item in missing.detections)
    assert any(item.state == "blind" for item in blind.detections)
