from __future__ import annotations

from pathlib import Path

from edl.inventory import (
    MAX_ACTIVE_DETECTIONS,
    DetectionRecord,
    Inventory,
    load_inventory,
    validate_inventory,
)


def test_repository_inventory_is_canonical() -> None:
    inventory = load_inventory()
    counts = inventory.counts()
    assert counts["active"] == 55
    assert counts["tested"] == 49
    assert counts["lab_promoted"] == 6
    assert counts["retired"] == 1
    assert counts["templates"] == 1
    assert counts["non_retired"] == 55
    assert sum(counts["by_domain_active"].values()) == 55
    assert len(inventory.active_ids) == 55
    assert validate_inventory(inventory) == []


def test_draft_and_retired_are_not_active() -> None:
    records = (
        DetectionRecord(
            "DET-END-001", "endpoint", "draft", "draft", "not_deployed", "1", "o", "", Path("x")
        ),
        DetectionRecord(
            "DET-END-002", "endpoint", "retired", "retired", "not_deployed", "1", "o", "", Path("y")
        ),
        DetectionRecord(
            "DET-END-003", "endpoint", "tested", "tested", "not_deployed", "1", "o", "", Path("z")
        ),
    )
    inventory = Inventory(records=records, templates=0, retired=1)
    assert [record.id for record in inventory.active] == ["DET-END-003"]
    assert [record.id for record in inventory.non_retired] == ["DET-END-001", "DET-END-003"]


def test_inventory_cap_is_enforced() -> None:
    records = tuple(
        DetectionRecord(
            f"DET-END-{index:03d}",
            "endpoint",
            "tested",
            "tested",
            "not_deployed",
            "1",
            "owner",
            "2027-01-01",
            Path("x"),
        )
        for index in range(MAX_ACTIVE_DETECTIONS + 1)
    )
    errors = validate_inventory(Inventory(records=records, templates=0, retired=0))
    assert any("ceiling" in error for error in errors)
