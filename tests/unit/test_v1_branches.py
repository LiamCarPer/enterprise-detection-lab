from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from edl import config
from edl.backends import (
    KustoBackend,
    _backend_query,
    _expected_cases,
    _package_path,
    run_conformance,
)
from edl.errors import DetectionError
from edl.holdout import HoldoutResult, holdout_path, run_holdout
from edl.shadow import _detection_path, render_shadow_report, run_shadow
from edl.translations import build_translations, render_translation_report, validate_translations


class FakeResponse:
    def __init__(self, status=200, payload=None, text="{}"):
        self.status_code = status
        self._payload = payload
        self.text = text

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeHTTP:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, json):  # noqa: ANN001
        self.calls.append((url, json))
        return self.responses.pop(0)

    def close(self):
        self.calls.append("close")


def test_kusto_post_error_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    for response, match in (
        (FakeResponse(payload=ValueError("no json")), "non-JSON"),
        (FakeResponse(payload=[]), "non-object"),
        (FakeResponse(payload={"error": "bad"}), "Kusto error"),
    ):
        monkeypatch.setattr(
            "edl.backends.httpx.Client", lambda response=response, **kwargs: FakeHTTP([response])
        )
        with pytest.raises(DetectionError, match=match):
            KustoBackend()


def test_kusto_query_empty_shapes(monkeypatch: pytest.MonkeyPatch) -> None:
    for payload in ({}, {"Tables": []}, {"Tables": ["bad"]}, {"Tables": [{"Rows": "bad"}]}):
        monkeypatch.setattr(
            "edl.backends.httpx.Client",
            lambda payload=payload, **kwargs: FakeHTTP([FakeResponse(payload=payload)]),
        )
        backend = KustoBackend()
        monkeypatch.setattr(backend, "_post", lambda *a, payload=payload, **k: payload)
        assert backend.query("Events") == set()
        backend.close()


def test_kusto_empty_bulk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "edl.backends.httpx.Client",
        lambda payload={}, **kwargs: FakeHTTP([FakeResponse(payload={})]),
    )
    backend = KustoBackend()
    backend.bulk("events", [], refresh=True)
    backend.close()


def test_package_and_backend_helpers(tmp_path: Path) -> None:
    with pytest.raises(DetectionError, match="Detection not found"):
        _package_path("DET-XXX-999", config.ROOT)
    assert _backend_query(tmp_path, "missing.sql") is None
    sources = {}
    from edl.detection import load_detection_package
    from edl.telemetry import load_sources

    sources = {source.id: source for source in load_sources(config.ROOT)}
    package_path = (
        config.ROOT / "detections" / "endpoint" / "encoded-powershell-non-powershell-parent"
    )
    expected = _expected_cases(package_path, sources)
    assert expected
    assert load_detection_package(package_path, sources)


def test_run_conformance_with_fakes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class FakeDuck:
        def __init__(self):
            self.docs = []

        def reset(self):
            self.docs = []

        def bulk(self, index, actions, refresh):
            self.docs = actions

        def query(self, sql):
            return {case_id for case_id, _ in self.docs if case_id.startswith("positive")}

        def close(self):
            pass

    class FakeKusto(FakeDuck):
        pass

    class FakeOpen:
        passed = True
        matched_ids = ("positive-001",)

    monkeypatch.setattr("edl.backends.DuckDBBackend", FakeDuck)
    monkeypatch.setattr("edl.backends.KustoBackend", FakeKusto)
    monkeypatch.setattr("edl.backends.run_detection", lambda *a, **k: FakeOpen())
    rows, matrix = run_conformance(config.ROOT)
    assert len(rows) == 7
    assert any(item["duckdb"] for item in matrix)
    assert all(row.duckdb and row.kusto for row in rows)


def test_translation_build_and_errors(tmp_path: Path) -> None:
    source = config.ROOT / "detections" / "endpoint" / "encoded-powershell-non-powershell-parent"
    target = tmp_path / "detections" / "endpoint" / "encoded"
    target.parent.mkdir(parents=True)
    shutil.copytree(source, target)
    written = build_translations(tmp_path)
    assert len(written) == 2
    assert validate_translations(tmp_path) == []
    assert "Sigma Translation" in render_translation_report(tmp_path)
    (target / "queries" / "splunk.spl").write_text("", encoding="utf-8")
    (target / "queries" / "elastic.json").write_text("{}", encoding="utf-8")
    errors = validate_translations(tmp_path)
    assert any("SPL translation" in error for error in errors)
    assert any("no query" in error for error in errors)
    (target / "queries" / "elastic.json").write_text("bad json", encoding="utf-8")
    assert any("not JSON" in error for error in validate_translations(tmp_path))


def test_holdout_correlation_and_error_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeClient:
        def __init__(self, limit):
            self.limit = limit
            self.actions = []

        def bulk(self, index, actions, refresh):
            self.actions = actions

        def search(self, index, body):
            return {
                "hits": {"hits": [{"_id": case_id} for case_id, _ in self.actions[: self.limit]]}
            }

        def delete_matching(self, index):
            pass

        def close(self):
            pass

    result = run_holdout("DET-IDN-004", client=FakeClient(4))
    assert result.passed
    assert HoldoutResult("x", 1, 1, 0, 0, 0, True).to_dict()["sample_size"] == 1

    bad = tmp_path / "lab" / "datasets" / "synthetic" / "holdout" / "DET-END-001.json"
    bad.parent.mkdir(parents=True)
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(DetectionError, match="non-empty"):
        run_holdout("DET-END-001", root=tmp_path)
    from edl.telemetry import load_sources

    sources = load_sources(config.ROOT)
    monkeypatch.setattr("edl.holdout.load_sources", lambda root: sources)
    monkeypatch.setattr(
        "edl.holdout._package_path",
        lambda detection_id, root: (
            config.ROOT / "detections" / "endpoint" / "macos-unsigned-user-writable-execution"
        ),
    )
    bad.write_text(json.dumps([{"not": "event"}]), encoding="utf-8")
    with pytest.raises(DetectionError, match="invalid"):
        run_holdout("DET-END-001", root=tmp_path)
    bad.write_text(json.dumps([{"event": {}, "source": "missing"}]), encoding="utf-8")
    with pytest.raises(DetectionError, match="unknown source"):
        run_holdout("DET-END-001", root=tmp_path)


def test_shadow_without_holdout_and_unknown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from edl.detection import DetectionResult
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
    monkeypatch.setattr("edl.shadow.holdout_path", lambda *a, **k: tmp_path / "missing.json")
    monkeypatch.setattr(
        "edl.shadow.run_mutations",
        lambda *a, **k: [MutationResult("DET-END-005", "x", True, True, "ok")],
    )
    result = run_shadow("DET-END-005", root=tmp_path)
    assert not result.passed
    assert "no holdout" in result.detail
    assert "Shadow and Promotion Evidence" in render_shadow_report(tmp_path)
    with pytest.raises(DetectionError, match="Detection not found"):
        _detection_path("DET-XXX-999", tmp_path)


def test_backend_package_path_success() -> None:
    assert (
        _package_path("DET-END-001", config.ROOT).name == "encoded-powershell-non-powershell-parent"
    )


def test_holdout_more_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from edl.telemetry import load_sources

    sources = load_sources(config.ROOT)
    monkeypatch.setattr("edl.holdout.load_sources", lambda root: sources)
    monkeypatch.setattr(
        "edl.holdout._package_path",
        lambda detection_id, root: (
            config.ROOT / "detections" / "endpoint" / "macos-unsigned-user-writable-execution"
        ),
    )
    bad = tmp_path / "lab" / "datasets" / "synthetic" / "holdout" / "DET-END-005.json"
    bad.parent.mkdir(parents=True)
    bad.write_text(json.dumps([{"event": {}, "source": "macos-endpoint"}]), encoding="utf-8")
    with pytest.raises(DetectionError, match="holdout item"):
        run_holdout("DET-END-005", root=tmp_path)
    event = json.loads(holdout_path("DET-END-005").read_text())[0]["event"]
    bad.write_text(
        json.dumps([{"event": event, "source": "macos-endpoint", "kind": "other"}]),
        encoding="utf-8",
    )
    with pytest.raises(DetectionError, match="invalid kind"):
        run_holdout("DET-END-005", root=tmp_path)


def test_shadow_promote_failures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from edl.shadow import _set_status, promote

    package = tmp_path / "detections" / "endpoint" / "x"
    package.mkdir(parents=True)
    (package / "meta.yaml").write_text("id: DET-END-999\n", encoding="utf-8")
    with pytest.raises(DetectionError, match="could not update status"):
        _set_status(package, "tested")
    (package / "meta.yaml").write_text(
        "id: DET-END-999\ntitle: Test\ndomain: endpoint\nstatus: production\n"
        "owner: endpoint-platform\nbackup_owner: detection-engineering\n"
        "review_date: '2027-06-30'\n",
        encoding="utf-8",
    )
    (package / "metrics.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("edl.shadow._detection_path", lambda detection_id, root: package)
    with pytest.raises(DetectionError, match="evaluation"):
        promote("DET-END-999", root=tmp_path)
    (package / "metrics.json").write_text(
        json.dumps(
            {
                "detection_id": "DET-END-999",
                "measured_at": "2026-11-30T00:00:00Z",
                "sample_size": 3,
                "evaluation_unit": "event",
                "precision": 1.0,
                "recall": 1.0,
                "false_positive_rate": 0.0,
                "latency_ms_p50": 1.0,
                "latency_ms_p95": 2.0,
                "method": "test",
                "limitations": ["small"],
                "evaluation": {
                    "schema_version": "2",
                    "unit": "event",
                    "corpus": {"id": "x", "sha256": "a" * 64},
                    "detector": {"id": "DET-END-999", "version": "1.0.0"},
                    "evaluator": {"version": "1.1.0"},
                    "sufficient_statistics": {
                        "true_positives": 1,
                        "false_positives": 0,
                        "true_negatives": 2,
                        "false_negatives": 0,
                    },
                    "populations": {
                        "actual_positive": 1,
                        "actual_negative": 2,
                        "predicted_positive": 1,
                    },
                    "candidate_query_hits": 1,
                    "completed_findings": 1,
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(DetectionError, match="promotion blocked"):
        promote("DET-END-999", root=tmp_path)


def test_translation_more_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from edl import translations

    with pytest.raises(DetectionError):
        translations.translate_rule(config.ROOT / "missing.yml")
    rule = (
        config.ROOT
        / "detections"
        / "endpoint"
        / "encoded-powershell-non-powershell-parent"
        / "rule.sigma.yml"
    )
    monkeypatch.setattr(
        "edl.translations.SplunkBackend.convert",
        lambda self, collection: (_ for _ in ()).throw(RuntimeError("bad")),
    )
    with pytest.raises(DetectionError, match="bad"):
        translations.translate_rule(rule)
    monkeypatch.undo()
    monkeypatch.setattr("edl.translations.SplunkBackend.convert", lambda self, collection: [])
    with pytest.raises(DetectionError, match="no query"):
        translations.translate_rule(rule)
    (tmp_path / "detections" / "identity" / "x").mkdir(parents=True)
    (tmp_path / "detections" / "identity" / "x" / "meta.yaml").write_text(
        "id: DET-IDN-999\n", encoding="utf-8"
    )
    assert build_translations(tmp_path) == []


def test_holdout_package_path_and_close() -> None:
    from edl.holdout import _package_path as holdout_package

    assert holdout_package("DET-END-005", config.ROOT).name.startswith("macos-")

    class FakeClient:
        def bulk(self, index, actions, refresh):
            self.actions = actions

        def search(self, index, body):
            return {"hits": {"hits": [{"_id": case_id} for case_id, _ in self.actions[:5]]}}

        def delete_matching(self, index):
            pass

        def close(self):
            self.closed = True

    fake = FakeClient()
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr("edl.holdout.OpenSearchClient", lambda: fake)
    result = run_holdout("DET-END-005", client=None)
    assert result.passed
    assert fake.closed
    monkeypatch.undo()


def test_shadow_detection_path_success_and_fail_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from edl.shadow import promote

    assert _detection_path("DET-END-005", config.ROOT).name.startswith("macos-")
    package = tmp_path / "detections" / "endpoint" / "x"
    package.mkdir(parents=True)
    (package / "meta.yaml").write_text(
        "id: DET-END-999\ntitle: Test\ndomain: endpoint\nstatus: tested\n",
        encoding="utf-8",
    )
    (package / "metrics.json").write_text("[]", encoding="utf-8")
    monkeypatch.setattr("edl.shadow._detection_path", lambda detection_id, root: package)
    with pytest.raises(DetectionError, match="must be an object"):
        promote("DET-END-999", root=tmp_path)


def test_translation_skip_none_and_missing_elastic(tmp_path: Path) -> None:
    (tmp_path / "investigations" / "x").mkdir(parents=True)
    (tmp_path / "investigations" / "x" / "meta.yaml").write_text("id: INV-999\n", encoding="utf-8")
    assert build_translations(tmp_path) == []
    target = tmp_path / "detections" / "endpoint" / "x"
    target.mkdir(parents=True)
    (target / "meta.yaml").write_text("id: DET-END-999\n", encoding="utf-8")
    (target / "queries").mkdir()
    (target / "queries" / "splunk.spl").write_text("search None", encoding="utf-8")
    errors = validate_translations(tmp_path)
    assert any("contains None" in error for error in errors)
    assert any("missing Elastic translation" in error for error in errors)


def test_path_helpers_skip_and_raise(tmp_path: Path) -> None:
    from edl.holdout import _package_path as holdout_package

    (tmp_path / "investigations" / "x").mkdir(parents=True)
    (tmp_path / "investigations" / "x" / "meta.yaml").write_text("id: INV-999\n", encoding="utf-8")
    with pytest.raises(DetectionError, match="Detection not found"):
        holdout_package("DET-END-005", tmp_path)
    with pytest.raises(DetectionError, match="Detection not found"):
        _detection_path("DET-END-005", tmp_path)
    (tmp_path / "detections" / "endpoint" / "x").mkdir(parents=True)
    (tmp_path / "detections" / "endpoint" / "x" / "meta.yaml").write_text(
        "id: DET-END-999\n", encoding="utf-8"
    )
    with pytest.raises(DetectionError, match="Detection not found"):
        holdout_package("DET-END-005", tmp_path)
    with pytest.raises(DetectionError, match="Detection not found"):
        _detection_path("DET-END-005", tmp_path)
