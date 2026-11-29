"""Versioned cloud configuration."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from . import config
from .errors import ValidationError
from .loader import load_json, load_mapping


@dataclass(frozen=True)
class CloudConfig:
    """Validated cloud configuration loaded from disk."""

    path: Path
    approved_lambda_code_buckets: frozenset[str]
    approved_lambda_image_registries: tuple[str, ...]

    def lambda_code_approved(self, bucket: str | None, image_uri: str | None) -> bool:
        """Return whether a Lambda code source is on the approved list."""
        if bucket:
            return bucket in self.approved_lambda_code_buckets
        if image_uri:
            return any(
                image_uri.startswith(registry) for registry in self.approved_lambda_image_registries
            )
        return False


@lru_cache(maxsize=8)
def _load_cached(path: str, mtime_ns: int) -> CloudConfig:
    target = Path(path)
    data = load_mapping(target)
    schema_path = config.SCHEMAS_DIR / "cloud.schema.json"
    try:
        schema: Any = load_json(schema_path)
    except ValidationError as exc:
        raise ValidationError(f"Cannot load cloud schema {schema_path}: {exc}") from exc

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(
        validator.iter_errors(data),
        key=lambda error: tuple(str(part) for part in error.path),
    )
    if errors:
        details = "; ".join(error.message for error in errors[:3])
        raise ValidationError(f"{target}: {details}")

    return CloudConfig(
        path=target,
        approved_lambda_code_buckets=frozenset(
            str(item) for item in data.get("approved_lambda_code_buckets", [])
        ),
        approved_lambda_image_registries=tuple(
            str(item) for item in data.get("approved_lambda_image_registries", [])
        ),
    )


def load_cloud_config(path: Path | None = None) -> CloudConfig:
    """Load and validate the cloud configuration."""
    target = path or config.CLOUD_CONFIG
    try:
        mtime_ns = target.stat().st_mtime_ns
    except OSError as exc:
        raise ValidationError(f"Cannot read cloud configuration {target}: {exc}") from exc
    return _load_cached(str(target), mtime_ns)


def lambda_code_approved(bucket: str | None, image_uri: str | None) -> bool:
    """Return whether a Lambda code source is approved."""
    return load_cloud_config().lambda_code_approved(bucket, image_uri)


def clear_cache() -> None:
    """Clear the cloud configuration cache."""
    _load_cached.cache_clear()
