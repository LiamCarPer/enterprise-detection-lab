from __future__ import annotations

import json
from pathlib import Path

import pytest

from edl import config
from edl.backends import (
    DuckDBBackend,
    KustoBackend,
    render_conformance,
    write_conformance,
)
from edl.errors import DetectionError
from edl.holdout import holdout_path, render_holdout_report, run_holdout, write_holdout_report
from edl.mutations import render_mutation_report, run_mutation, run_mutations, write_mutation_report
from edl.replay import (
    _percentile,
    generate_replay,
    render_backtest,
    run_backtest,
    write_backtest,
    write_replay_manifest,
)
from edl.shadow import render_shadow_report, rollback, run_shadow, write_shadow_report


class FakeClient:
    def __init__(self, mode: str = "positive", limit: int | None = None) -> None:
        self.mode = mode
        self.limit = limit
        self.actions: list[tuple[str, dict[str, object]]] = []
        self.deleted: list[str] = []
        self.closed = False

    def bulk(self, index, actions, *, refresh):  # noqa: ANN001
        self.actions = list(actions)

    def search(self, index, body):  # noqa: ANN001
        if self.mode == "all":
            hits = [{"_id": case_id} for case_id, _ in self.actions]
        elif self.limit is not None:
            hits = [{"_id": case_id} for case_id, _ in self.actions[: self.limit]]
        else:
            hits = [
                {"_id": case_id}
                for case_id, document in self.actions
                if case_id.startswith("positive")
                or case_id.startswith("holdout")
                and document.get("event_class") != "other"
            ]
        return {"hits": {"hits": hits}}

    def delete_matching(self, index):  # noqa: ANN001
        self.deleted.append(index)

    def close(self) -> None:
        self.closed = True


def test_duckdb_backend_round_trip() -> None:
    backend = DuckDBBackend()
    backend.bulk(
        "events",
        [("a", {"source": "x", "value": 1}), ("b", {"source": "y", "value": 2})],
        refresh=True,
    )
    assert backend.query(
        "SELECT case_id FROM events WHERE json_extract_string(doc, '$.source') = 'x'"
    ) == {"a"}
    backend.reset()
    assert backend.query("SELECT case_id FROM events") == set()
    backend.close()


def test_kusto_backend_with_fake_post(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class FakeResponse:
        status_code = 200
        text = "{}"

        def json(self):
            return {"Tables": [{"Rows": [["a"]]}]}

    class FakeHTTP:
        def post(self, url, json):  # noqa: ANN001
            calls.append(url)
            return FakeResponse()

        def close(self):
            calls.append("close")

    monkeypatch.setattr("edl.backends.httpx.Client", lambda **kwargs: FakeHTTP())
    backend = KustoBackend()
    backend.reset()
    backend.bulk("events", [("a", {"source": "x"})], refresh=True)
    assert backend.query("Events | project case_id") == {"a"}
    backend.close()
    assert any("mgmt" in call for call in calls)
    assert any("query" in call for call in calls)


def test_kusto_backend_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeResponse:
        status_code = 500
        text = "boom"

        def json(self):
            return {}

    class FakeHTTP:
        def post(self, url, json):  # noqa: ANN001
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr("edl.backends.httpx.Client", lambda **kwargs: FakeHTTP())
    with pytest.raises(DetectionError, match="HTTP 500"):
        KustoBackend()


def test_conformance_report_text(tmp_path: Path) -> None:
    from edl.backends import ConformanceRow

    rows = [ConformanceRow("DET-END-001", True, True, True, "ok")]
    matrix = [
        {
            "detection_id": "DET-END-001",
            "domain": "endpoint",
            "opensearch": True,
            "duckdb": True,
            "kusto": True,
        }
    ]
    text = render_conformance(rows, matrix)
    assert "Backend Conformance" in text
    write_conformance(tmp_path / "conf.md", rows, matrix)
    assert (tmp_path / "conf.md").is_file()


def test_holdout_runs_with_fake_client() -> None:
    client = FakeClient("first", limit=5)
    result = run_holdout("DET-END-005", client=client)
    assert result.sample_size > 0
    assert result.passed
    report = render_holdout_report([result])
    assert "Holdout Results" in report
    write_holdout_report(Path("/tmp/opencode/holdout.md"), [result])
    assert holdout_path("DET-END-005").is_file()


def test_holdout_missing_and_invalid(tmp_path: Path) -> None:
    with pytest.raises(DetectionError, match="Holdout not found"):
        run_holdout("DET-END-001", root=tmp_path)


def test_mutations_run_with_fake_client() -> None:
    client = FakeClient("positive")
    result = run_mutations("DET-END-005", client=client)
    assert len(result) == 8
    assert all(item.passed for item in result)
    text = render_mutation_report(result)
    assert "Mutation Results" in text
    write_mutation_report(Path("/tmp/opencode/mutations.md"), result)
    with pytest.raises(DetectionError, match="Unknown mutation"):
        run_mutation("DET-END-005", "missing", client=client)


def test_replay_generation_and_backtest() -> None:
    events = generate_replay(days=2)
    assert events
    assert any(event.injected for event in events)
    assert _percentile([], 0.5) == 0.0
    assert _percentile([1.0], 0.95) == 1.0
    rows = run_backtest(client=FakeClient("all"))
    assert len(rows) == 56
    text = render_backtest(rows, len(events))
    assert "Replay Backtest" in text
    write_backtest(Path("/tmp/opencode/backtest.md"), rows, len(events))
    write_replay_manifest(Path("/tmp/opencode/replay.json"), events)
    assert json.loads(Path("/tmp/opencode/replay.json").read_text())["events"] == len(events)


def test_shadow_run_uses_fake_results(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from edl.detection import DetectionResult
    from edl.holdout import HoldoutResult
    from edl.mutations import MutationResult

    monkeypatch.setattr(
        "edl.shadow._detection_path",
        lambda detection_id, root: (
            config.ROOT / "detections" / "endpoint" / "macos-unsigned-user-writable-execution"
        ),
    )
    monkeypatch.setattr(
        "edl.shadow.run_detection",
        lambda *a, **k: DetectionResult(
            "DET-END-005",
            "t",
            Path("."),
            1,
            1,
            0,
            0,
            1,
            0,
            0,
            1,
            1.0,
            1.0,
            0.0,
            1.0,
            2.0,
            (),
            (),
            (),
        ),
    )
    monkeypatch.setattr("edl.shadow.holdout_path", lambda *a, **k: tmp_path / "holdout.json")
    (tmp_path / "holdout.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr(
        "edl.shadow.run_holdout",
        lambda *a, **k: HoldoutResult("DET-END-005", 1, 1, 0, 0, 1, True),
    )
    monkeypatch.setattr(
        "edl.shadow.run_mutations",
        lambda *a, **k: [MutationResult("DET-END-005", "field_order", True, True, "ok")],
    )
    result = run_shadow("DET-END-005", root=tmp_path)
    assert result.passed
    assert render_shadow_report(tmp_path).startswith("# Shadow and Promotion Evidence")
    write_shadow_report(tmp_path / "shadow.md", tmp_path)
    assert (tmp_path / "shadow.md").is_file()


def test_shadow_promote_and_rollback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    package = tmp_path / "detections" / "endpoint" / "x"
    package.mkdir(parents=True)
    (package / "meta.yaml").write_text(
        "id: DET-END-999\ntitle: Test\ndomain: endpoint\nstatus: tested\n"
        "owner: endpoint-platform\nbackup_owner: detection-engineering\n"
        "review_date: '2027-06-30'\n",
        encoding="utf-8",
    )
    (package / "metrics.json").write_text(
        json.dumps(
            {
                "detection_id": "DET-END-999",
                "prevalence_assumption": 0.001,
                "confidence_intervals": {},
                "holdout_size": 2,
                "mutation_cases": 8,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("edl.shadow._detection_path", lambda detection_id, root: package)
    monkeypatch.setattr(
        "edl.shadow.run_shadow",
        lambda *a, **k: __import__("edl.shadow", fromlist=["ShadowResult"]).ShadowResult(
            "DET-END-999", True, True, True, True, "ok"
        ),
    )
    from edl.shadow import promote

    result = promote("DET-END-999", root=tmp_path)
    assert result.passed
    assert "status: production" in (package / "meta.yaml").read_text()
    rollback("DET-END-999", root=tmp_path)
    assert "status: tested" in (package / "meta.yaml").read_text()
