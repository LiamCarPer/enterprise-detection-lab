from __future__ import annotations

from edl.shadow_eval import load_shadow_comparisons


def test_shadow_cases_cover_reject_promote_and_inconclusive() -> None:
    comparisons = load_shadow_comparisons()
    decisions = {item.candidate.detection_id: item.decision for item in comparisons}
    assert decisions["DET-IDN-009"] == "reject"
    assert decisions["DET-AGT-003"] == "promote"
    assert decisions["DET-END-006"] == "inconclusive"
    assert comparisons[0].new_findings
    assert comparisons[0].removed_findings
