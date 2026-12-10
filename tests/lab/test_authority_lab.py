from __future__ import annotations

import pytest

from edl.authority import load_authority_scenarios
from edl.authority_lab import write_authority_events
from edl.ingest import OpenSearchClient

pytestmark = pytest.mark.lab


def test_authority_events_ingest_as_independent_producers() -> None:
    scenario = load_authority_scenarios()[2]
    client = OpenSearchClient()
    index = None
    try:
        index, events = write_authority_events(scenario, client=client)
        response = client.search(
            index,
            {
                "size": 20,
                "query": {"match_all": {}},
                "aggs": {
                    "sources": {"terms": {"field": "source", "size": 20}},
                    "classes": {"terms": {"field": "event_class", "size": 20}},
                },
            },
        )
        hits = response["hits"]["hits"]
        assert len(hits) == len(events.events)
        sources = {hit["_source"]["source"] for hit in hits}
        assert sources == {
            "agent-identity",
            "agent-tool-gateway",
            "agent-policy",
            "agent-resource",
        }
        assert all(hit["_source"]["tenant_id"] == scenario.tenant for hit in hits)
        assert all("credential_secret" not in hit["_source"] for hit in hits)
        assert all("secret_value" not in hit["_source"] for hit in hits)
    finally:
        if index:
            client.delete_matching(index)
        client.close()
