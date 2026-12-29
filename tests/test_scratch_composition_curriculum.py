from __future__ import annotations

import sys
from pathlib import Path

import pytest

pytest.importorskip("mlx.core")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from scripts.build_scratch_composition_curriculum import (  # noqa: E402
    conditions,
    split_for_key,
    structural_key,
)


def test_structural_group_erases_constants_but_retains_operators_and_read_types() -> None:
    first = structural_key("uint8(2) + uint8(3) == 13")
    assert first == structural_key("uint8(5) + uint8(6) == 29")
    assert first != structural_key("uint16(2) + uint8(3) == 13")
    assert first != structural_key("uint8(2) - uint8(3) == 13")
    assert split_for_key(first, set()) == split_for_key(first, set())


def test_inspected_development_structures_never_enter_structural_holdout() -> None:
    key = structural_key("uint8(2) + uint8(3) == 13")
    assert split_for_key(key, {key}) == "train"


def test_curriculum_generation_is_seeded_and_covers_all_composition_families() -> None:
    rows = conditions(130, 91027)
    assert rows == conditions(130, 91027)
    assert rows != conditions(130, 91028)
    assert len({family for family, _ in rows}) == 13
