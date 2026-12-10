from __future__ import annotations

from pathlib import Path

import pytest

from edl import config
from edl.detection import run_detections
from edl.ingest import OpenSearchClient
from edl.loader import load_json, load_mapping
from edl.utils import sha256_file

pytestmark = pytest.mark.lab

INVESTIGATIONS = (
    config.ROOT / "investigations" / "01-identity-to-cloud",
    config.ROOT / "investigations" / "02-endpoint-to-cloud",
    config.ROOT / "investigations" / "03-saas-mailbox-takeover",
    config.ROOT / "investigations" / "04-denied-external-sharing",
    config.ROOT / "investigations" / "05-oauth-consent-grant",
    config.ROOT / "investigations" / "06-admin-oauth-grant",
    config.ROOT / "investigations" / "07-session-replay",
    config.ROOT / "investigations" / "08-impossible-travel",
    config.ROOT / "investigations" / "09-anomalous-token-mail",
    config.ROOT / "investigations" / "10-sensitive-oauth-file-access",
    config.ROOT / "investigations" / "11-network-tunneling-external-infrastructure",
    config.ROOT / "investigations" / "12-kubernetes-privileged-pod-host-escape",
    config.ROOT / "investigations" / "13-cicd-supply-chain-cloud-compromise",
    config.ROOT / "investigations" / "14-ai-agent-mcp-data-exfiltration",
    config.ROOT / "investigations" / "15-macos-infostealer-saas-cloud",
    config.ROOT / "investigations" / "16-finance-insider-dlp-exfiltration",
)
EXPECTED_DETECTIONS = {
    "INV-001": {
        "DET-IDN-001",
        "DET-IDN-002",
        "DET-CLD-001",
        "DET-CLD-002",
        "DET-CLD-003",
    },
    "INV-002": {
        "DET-END-001",
        "DET-CLD-001",
        "DET-CLD-002",
    },
    "INV-003": {
        "DET-SAA-001",
        "DET-SAA-003",
        "DET-SAA-005",
        "DET-SAA-006",
        "DET-SAA-007",
        "DET-SAA-008",
    },
    "INV-004": {
        "DET-SAA-008",
        "DET-SAA-009",
    },
    "INV-005": {
        "DET-IDN-001",
        "DET-IDN-004",
        "DET-IDN-009",
    },
    "INV-006": {
        "DET-IDN-005",
    },
    "INV-007": {
        "DET-IDN-001",
        "DET-IDN-006",
    },
    "INV-008": {
        "DET-IDN-001",
        "DET-IDN-007",
    },
    "INV-009": {
        "DET-IDN-008",
    },
    "INV-010": {
        "DET-IDN-010",
    },
    "INV-011": {"DET-NET-001", "DET-NET-002"},
    "INV-012": {"DET-K8S-001", "DET-K8S-002", "DET-K8S-003"},
    "INV-013": {"DET-SAA-002", "DET-SAA-010", "DET-SAA-011", "DET-CLD-001"},
    "INV-014": {
        "DET-AGT-001",
        "DET-AGT-002",
        "DET-AGT-003",
        "DET-AGT-004",
        "DET-AGT-005",
        "DET-AGT-006",
    },
    "INV-015": {
        "DET-END-005",
        "DET-END-006",
        "DET-END-007",
        "DET-END-008",
        "DET-IDN-006",
        "DET-CLD-001",
    },
    "INV-016": {"DET-SAA-001", "DET-SAA-007", "DET-SAA-008", "DET-SAA-009", "DET-SAA-012"},
}


@pytest.mark.parametrize("path", INVESTIGATIONS, ids=lambda item: item.name)
def test_investigation_evidence_query_and_detections(path: Path) -> None:
    meta = load_mapping(path / "meta.yaml")
    investigation_id = str(meta["id"])

    evidence_ids = set()
    for evidence in meta["evidence"]:
        evidence_path = path / evidence["path"]
        assert evidence_path.is_file()
        evidence_ids.add(str(evidence["id"]))
        if "sha256" in evidence:
            assert sha256_file(evidence_path) == evidence["sha256"]

    timeline_ids = {str(item["evidence_id"]) for item in meta["timeline"] if "evidence_id" in item}
    assert timeline_ids <= evidence_ids

    query = load_json(path / "queries" / "opensearch.json")
    linked_detections = set(meta["detections"])
    assert linked_detections == EXPECTED_DETECTIONS[investigation_id]

    client = OpenSearchClient()
    try:
        payload = client.search("edl-events-*", query)
        hits = payload.get("hits", {}).get("hits", [])
        assert isinstance(hits, list)
        query_backed = [
            item for item in meta["evidence"] if item.get("type") not in {"note", "screenshot"}
        ]
        assert len(hits) >= len(query_backed)

        for detection_id in sorted(linked_detections):
            results = run_detections(
                config.ROOT,
                detection_id=detection_id,
                client=client,
                latency_runs=1,
            )
            assert results
            assert all(result.passed for result in results), detection_id
    finally:
        client.close()
