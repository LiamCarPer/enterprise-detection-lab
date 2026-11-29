from __future__ import annotations

import pytest

from edl import config
from edl.backends import run_conformance

pytestmark = pytest.mark.lab


def test_supported_detections_conform_on_three_backends() -> None:
    rows, matrix = run_conformance(config.ROOT)
    assert len(rows) == 7
    assert all(row.opensearch and row.duckdb and row.kusto for row in rows)
    assert len(matrix) >= 55
