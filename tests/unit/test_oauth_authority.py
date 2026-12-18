from __future__ import annotations

from edl.oauth_authority import build_oauth_lineage, render_oauth_lineage


def test_oauth_authority_lineage_separates_application_and_principal() -> None:
    lineages = {item.scenario: item for item in build_oauth_lineage()}
    positive = lineages["pos-1"]
    negative = lineages["neg-2"]
    assert positive.principal == "analyst@example.test"
    assert positive.application_id
    assert positive.access_matches_consent is True
    assert negative.access_matches_consent is False
    assert "credential reference" in positive.missing_relationships
    assert "token issuance or exchange evidence" in positive.missing_relationships
    report = render_oauth_lineage(list(lineages.values()))
    assert "OAuth Authority Lineage" in report
    assert "Token issuance" in report
