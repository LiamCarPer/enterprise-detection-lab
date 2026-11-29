from __future__ import annotations

import json
from pathlib import Path

from edl import config
from edl.detection import _correlation_hit, load_detection_package
from edl.telemetry import load_sources

PACKAGE = Path(__file__).resolve().parents[1]


def test_metadata_and_query_are_present() -> None:
    meta = (PACKAGE / "meta.yaml").read_text()
    assert "id: DET-IDN-014" in meta
    query = json.loads((PACKAGE / "queries" / "opensearch.json").read_text())
    assert "query" in query


def test_fixtures_are_synthetic_and_complete() -> None:
    for kind in ("positive", "negative", "benign"):
        fixtures = json.loads((PACKAGE / "fixtures" / f"{kind}.json").read_text())
        assert fixtures
        assert all(item["synthetic"] is True for item in fixtures)


def _load_package():
    sources = {source.id: source for source in load_sources(config.ROOT)}
    package = load_detection_package(PACKAGE, sources)
    assert package.correlation is not None
    return package


def test_positive_scenarios_match() -> None:
    package = _load_package()
    positives = {case.scenario for case in package.cases if case.kind == "positive"}
    for scenario in positives:
        cases = [case for case in package.cases if case.scenario == scenario]
        assert _correlation_hit(cases, package.correlation)  # type: ignore[arg-type]


def test_negative_and_benign_scenarios_do_not_match() -> None:
    package = _load_package()
    for kind in ("negative", "benign"):
        scenarios = {case.scenario for case in package.cases if case.kind == kind}
        for scenario in scenarios:
            cases = [case for case in package.cases if case.scenario == scenario]
            assert not _correlation_hit(cases, package.correlation)  # type: ignore[arg-type]
