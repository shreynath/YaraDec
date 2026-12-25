"""Synthetic generator and split-quality tests."""

from __future__ import annotations

from yaradec.training.dataset import quality_report
from yaradec.training.generator import generate_examples
from yaradec.training.pattern_generator import generate_pattern_examples


def test_generation_is_seeded_unique_and_split_by_structure() -> None:
    left = generate_examples(count=100, seed=458)
    right = generate_examples(count=100, seed=458)
    assert left == right
    assert len({item.source for item in left}) == 100
    records = [item.to_dict() for item in left]
    report = quality_report(records)
    assert report["structure_leaks"] == []
    assert report["training_authorized"] is False


def test_generation_changes_with_seed() -> None:
    first = generate_examples(count=20, seed=1)
    second = generate_examples(count=20, seed=2)
    assert [item.source for item in first] != [item.source for item in second]


def test_pattern_generation_is_seeded_and_topology_grouped() -> None:
    left = generate_pattern_examples(count=75, seed=5458)
    right = generate_pattern_examples(count=75, seed=5458)
    assert left == right
    assert len({item.source for item in left}) == 75
    structure_splits: dict[str, set[str]] = {}
    for item in left:
        structure_splits.setdefault(item.structure, set()).add(item.split)
        assert item.to_dict()["source_exposed_to_recovery"] is False
    assert all(len(splits) == 1 for splits in structure_splits.values())
