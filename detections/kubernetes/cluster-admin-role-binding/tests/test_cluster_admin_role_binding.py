from __future__ import annotations

import json
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
FIXTURE_KINDS = ("positive", "negative", "benign")


def test_query_targets_cluster_admin_bindings() -> None:
    query = json.dumps(json.loads((PACKAGE / "queries" / "opensearch.json").read_text()))
    assert "kubernetes-audit" in query
    assert "rolebindings" in query
    assert "clusterrolebindings" in query
    assert '"binding_cluster_admin": true' in query


def test_metadata_declares_rbac_mapping() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-K8S-003" in meta
    assert "source: kubernetes-audit" in meta
    assert "T1098" in meta
    assert "status: tested" in meta


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in FIXTURE_KINDS:
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert len(fixtures) == 5
        assert all(item["synthetic"] is True for item in fixtures)
        assert all(item["source"] == "kubernetes-audit" for item in fixtures)


def test_positive_fixtures_bind_cluster_admin() -> None:
    fixtures = json.loads((PACKAGE / "fixtures" / "positive.json").read_text())
    for item in fixtures:
        event = item["event"]
        assert event["verb"] in {"create", "patch", "update"}
        assert event["objectRef"]["resource"] in {"rolebindings", "clusterrolebindings"}
        assert event["requestObject"]["roleRef"]["name"] == "cluster-admin"
        assert event["responseStatus"]["code"] < 400
