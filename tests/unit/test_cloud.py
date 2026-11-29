from __future__ import annotations

from pathlib import Path

import pytest

from edl.cloud import clear_cache, lambda_code_approved, load_cloud_config
from edl.errors import ValidationError


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_load_cloud_config_from_repository() -> None:
    config = load_cloud_config()
    assert config.path.name == "cloud.yaml"
    assert config.approved_lambda_code_buckets == frozenset({"lab-code"})
    assert config.approved_lambda_image_registries == (
        "123456789012.dkr.ecr.eu-west-1.amazonaws.com",
    )


def test_lambda_code_approval() -> None:
    assert lambda_code_approved("lab-code", None) is True
    assert lambda_code_approved(None, "123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:1") is True
    assert lambda_code_approved("untrusted-code", None) is False
    assert lambda_code_approved(None, "public.ecr.aws/lambda/python:3.12") is False
    assert lambda_code_approved(None, None) is False


def test_load_cloud_config_custom_path(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "cloud.yaml",
        "version: 1\napproved_lambda_code_buckets:\n  - other-code\n"
        "approved_lambda_image_registries: []\n",
    )
    config = load_cloud_config(path)
    assert config.approved_lambda_code_buckets == frozenset({"other-code"})
    assert config.approved_lambda_image_registries == ()


def test_load_cloud_config_rejects_missing_lists(tmp_path: Path) -> None:
    path = _write(tmp_path / "cloud.yaml", "version: 1\n")
    with pytest.raises(ValidationError):
        load_cloud_config(path)


def test_load_cloud_config_rejects_duplicate_buckets(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "cloud.yaml",
        "version: 1\napproved_lambda_code_buckets:\n  - lab-code\n  - lab-code\n"
        "approved_lambda_image_registries: []\n",
    )
    with pytest.raises(ValidationError):
        load_cloud_config(path)


def test_load_cloud_config_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="Cannot read cloud configuration"):
        load_cloud_config(tmp_path / "missing.yaml")


def test_load_cloud_config_reports_missing_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _write(
        tmp_path / "cloud.yaml",
        "version: 1\napproved_lambda_code_buckets: []\napproved_lambda_image_registries: []\n",
    )
    monkeypatch.setattr("edl.cloud.config.SCHEMAS_DIR", tmp_path / "missing-schemas")
    with pytest.raises(ValidationError, match="Cannot load cloud schema"):
        load_cloud_config(path)


def test_clear_cache_reloads_changed_config(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "cloud.yaml",
        "version: 1\napproved_lambda_code_buckets:\n  - first-code\n"
        "approved_lambda_image_registries: []\n",
    )
    assert load_cloud_config(path).approved_lambda_code_buckets == frozenset({"first-code"})
    _write(
        path,
        "version: 1\napproved_lambda_code_buckets:\n  - second-code\n"
        "approved_lambda_image_registries: []\n",
    )
    clear_cache()
    assert load_cloud_config(path).approved_lambda_code_buckets == frozenset({"second-code"})
