from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edl import config
from edl.docs_check import _reject_duplicate_keys, check_links
from edl.drift import _source_detections, evaluate_drift
from edl.errors import DetectionError, IngestError
from edl.ingest import CanonicalEvent
from edl.mutations import _mutated_cases, _package_path, run_mutation
from edl.replay import _package_for


def test_cli_artifact_ids_non_string(monkeypatch: pytest.MonkeyPatch) -> None:
    from edl.cli import _artifact_ids

    class Ref:
        kind = "detection"
        meta_path = Path("x")
        path = Path("x")

    monkeypatch.setattr("edl.cli.discover_artifacts", lambda root: [Ref()])
    monkeypatch.setattr("edl.cli.load_mapping", lambda path: {"id": 123})
    assert _artifact_ids() == (set(), set())


def test_docs_empty_link_and_duplicate() -> None:
    assert _reject_duplicate_keys([("a", 1)]) == {"a": 1}
    root = Path("/tmp/opencode/docs-empty-link")
    if root.exists():
        shutil.rmtree(root)
    (root / "docs").mkdir(parents=True)
    (root / "README.md").write_text(
        "# T\n\n```mermaid\nflowchart LR\nA-->B\n```\n", encoding="utf-8"
    )
    (root / "docs" / "x.md").write_text("# X\n\n[x](?#)\n", encoding="utf-8")
    assert check_links(root) == []


def test_drift_telemetry_not_list_and_accepted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    package = tmp_path / "detections" / "endpoint" / "x"
    package.mkdir(parents=True)
    (package / "meta.yaml").write_text("id: DET-END-999\ntelemetry: bad\n", encoding="utf-8")
    assert _source_detections(tmp_path) == {}

    def fake_normalize(source, raw, ingest_time):  # noqa: ANN001
        return CanonicalEvent(
            source=source.id,
            event_class="process_exec",
            event_time=datetime(2026, 1, 1, tzinfo=UTC),
            ingest_time=ingest_time,
            document={"source": source.id},
            dedup_id="x",
        )

    monkeypatch.setattr("edl.drift.normalize_event", fake_normalize)
    results = evaluate_drift(config.ROOT)
    assert any("accepted without" in result.detail for result in results)
    assert any(result.detail == "undeclared enum accepted" for result in results)


def test_drift_other_source_and_latency_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_normalize(source, raw, ingest_time):  # noqa: ANN001
        return CanonicalEvent(
            source=source.id,
            event_class="process_exec",
            event_time=datetime(2026, 1, 1, tzinfo=UTC),
            ingest_time=ingest_time,
            document={"source": source.id},
            dedup_id="x",
        )

    monkeypatch.setattr("edl.drift.normalize_event", fake_normalize)
    results = evaluate_drift(config.ROOT, source_id="okta-system-log")
    assert results
    calls = {"n": 0}

    def flaky(*args, **kwargs):  # noqa: ANN001
        calls["n"] += 1
        if calls["n"] <= 2:
            return datetime(2026, 1, 1, tzinfo=UTC)
        raise IngestError("bad")

    monkeypatch.setattr("edl.drift.parse_timestamp", flaky)
    results = evaluate_drift(config.ROOT)
    assert any(result.drift_class == "latency" for result in results)


def test_mutation_skip_unknown_and_invalid(tmp_path: Path) -> None:
    (tmp_path / "investigations" / "x").mkdir(parents=True)
    (tmp_path / "investigations" / "x" / "meta.yaml").write_text("id: INV-999\n", encoding="utf-8")
    with pytest.raises(DetectionError, match="Detection not found"):
        _package_path("DET-END-999", tmp_path)
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "fixtures").mkdir()
    for kind in ("positive", "negative", "benign"):
        (package / "fixtures" / f"{kind}.json").write_text(
            json.dumps([{"event": {}, "source": "missing"}]), encoding="utf-8"
        )
    with pytest.raises(DetectionError, match="Unknown source"):
        _mutated_cases(package, {}, "field_order")
    (package / "fixtures" / "positive.json").write_text(
        json.dumps([{"event": {}, "source": "macos-endpoint"}]), encoding="utf-8"
    )
    from edl.telemetry import load_sources

    sources = {source.id: source for source in load_sources(config.ROOT)}
    with pytest.raises(DetectionError, match="missing required"):
        _mutated_cases(package, sources, "field_order")


def test_mutation_not_applicable_and_close(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    source = config.ROOT / "detections" / "endpoint" / "macos-unsigned-user-writable-execution"
    target = tmp_path / "pkg"
    shutil.copytree(source, target)
    for kind in ("positive", "negative", "benign"):
        (target / "fixtures" / f"{kind}.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr("edl.mutations._package_path", lambda *a, **k: target)
    result = run_mutation("DET-END-005", "field_order", client=None)
    assert not result.applicable
    # restore fixtures for the close path
    shutil.rmtree(target)
    shutil.copytree(source, target)
    monkeypatch.setattr("edl.mutations._package_path", lambda *a, **k: target)

    class FakeClient:
        def bulk(self, index, actions, refresh):
            self.actions = actions

        def search(self, index, body):
            return {
                "hits": {
                    "hits": [
                        {"_id": case_id}
                        for case_id, _ in self.actions
                        if case_id.startswith("positive")
                    ]
                }
            }

        def delete_matching(self, index):
            pass

        def close(self):
            self.closed = True

    fake = FakeClient()
    monkeypatch.setattr("edl.mutations.OpenSearchClient", lambda: fake)
    result = run_mutation("DET-END-005", "field_order", client=None)
    assert result.applicable
    assert fake.closed


def test_replay_package_and_fixture_errors(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "investigations" / "x").mkdir(parents=True)
    (tmp_path / "investigations" / "x" / "meta.yaml").write_text("id: INV-999\n", encoding="utf-8")
    with pytest.raises(DetectionError, match="Detection not found"):
        _package_for("DET-END-999", tmp_path)
    from edl.replay import generate_replay

    real_load = __import__("edl.replay", fromlist=["load_json"]).load_json

    def fake_load(path):
        if path.name == "positive.json":
            return {}
        return real_load(path)

    monkeypatch.setattr("edl.replay.load_json", fake_load)
    events = generate_replay(config.ROOT)
    assert events


def test_replay_injected_source_skips(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from edl.replay import generate_replay

    package = tmp_path / "pkg"
    package.mkdir()
    (package / "fixtures").mkdir()
    (package / "fixtures" / "positive.json").write_text(
        json.dumps([{"event": {}, "source": "other"}]), encoding="utf-8"
    )
    monkeypatch.setattr("edl.replay._package_for", lambda *a, **k: package)
    events = generate_replay(config.ROOT)
    assert events

    real_sources = __import__("edl.replay", fromlist=["load_sources"]).load_sources

    def sources_without_macos(root):
        return [source for source in real_sources(root) if source.id != "macos-endpoint"]

    monkeypatch.setattr("edl.replay.load_sources", sources_without_macos)
    (package / "fixtures" / "positive.json").write_text(
        json.dumps([{"event": {}, "source": "macos-endpoint"}]), encoding="utf-8"
    )
    events = generate_replay(config.ROOT)
    assert events


def test_run_backtest_close(monkeypatch: pytest.MonkeyPatch) -> None:
    from edl.replay import run_backtest

    class FakeClient:
        def bulk(self, index, actions, refresh):
            self.actions = actions

        def search(self, index, body):
            return {"hits": {"hits": []}}

        def delete_matching(self, index):
            pass

        def close(self):
            self.closed = True

    fake = FakeClient()
    monkeypatch.setattr("edl.replay.generate_replay", lambda root: [])
    monkeypatch.setattr("edl.replay.OpenSearchClient", lambda: fake)
    rows = run_backtest(config.ROOT, client=None)
    assert rows
    assert fake.closed
