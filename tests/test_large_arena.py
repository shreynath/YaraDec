"""Scaling and rejection tests for compact relocation decoding."""

from __future__ import annotations

import struct
import uuid

import pytest

from tests.helpers import arena_file
from yaradec.binary.format import COMPILED_SECTION_COUNT
from yaradec.binary.parser import parse_compiled_file
from yaradec.errors import Cancelled, FormatError, ResourceLimit
from yaradec.limits import HARD_MAX_RELOCATIONS, LARGE_ARTIFACT, STANDARD
from yaradec.production.models import Policy


def _file(relocations: int) -> bytes:
    sections = [b""] * COMPILED_SECTION_COUNT
    sections[5] = b"\xff" * 8
    sections[11] = struct.pack("<III", 0, 0, 0)
    return arena_file(sections) + struct.pack("<II", 5, 0) * relocations


def test_repeated_sites_stay_compact_and_unique_check_sees_duplicates() -> None:
    arena = parse_compiled_file(_file(100_000))
    assert len(arena.relocations) == 100_000
    assert arena.reloc_sites(5) == {0}
    assert arena.relocations.has_duplicate_sites()


def test_standard_relocation_ceiling_is_a_resource_limit() -> None:
    with pytest.raises(ResourceLimit, match="relocation count"):
        parse_compiled_file(_file(STANDARD.max_relocations + 1))


def test_large_profile_accepts_past_the_standard_ceiling() -> None:
    count = STANDARD.max_relocations + 1
    arena = parse_compiled_file(
        _file(count),
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    assert len(arena.relocations) == count


def test_callers_cannot_exceed_the_hard_relocation_cap() -> None:
    with pytest.raises(ValueError, match="hard limit"):
        parse_compiled_file(_file(1), max_relocations=HARD_MAX_RELOCATIONS + 1)


def test_malformed_target_and_extreme_site_are_rejected() -> None:
    sections = [b""] * COMPILED_SECTION_COUNT
    sections[5] = struct.pack("<II", 99, 0)
    sections[11] = struct.pack("<III", 0, 0, 0)
    data = arena_file(sections, relocations=[(5, 0)])
    with pytest.raises(FormatError, match="points at buffer 99"):
        parse_compiled_file(data)
    sections[5] = b"\xff" * 8
    extreme = arena_file(sections, relocations=[(5, 0xFFFFFFF8)])
    with pytest.raises(FormatError, match="outside section"):
        parse_compiled_file(extreme)
    with pytest.raises(FormatError, match="multiple of 8"):
        parse_compiled_file(arena_file(sections) + b"\x00" * 4)


def test_cancellation_stops_a_relocation_scan() -> None:
    with pytest.raises(Cancelled, match="cancelled"):
        parse_compiled_file(_file(70_000), should_cancel=lambda: True)


def test_progress_reports_the_full_scan() -> None:
    seen: list[tuple[int, int]] = []
    parse_compiled_file(_file(70_000), on_progress=lambda done, total: seen.append((done, total)))
    assert seen[-1] == (70_000, 70_000)


def test_policy_and_api_reject_caller_supplied_ceiling_bypass() -> None:
    with pytest.raises(ValueError, match="256 MiB"):
        Policy(max_artifact_bytes=512 * 1024 * 1024)
    with pytest.raises(ValueError, match="8000000"):
        Policy(max_relocations=8_000_001)
    pydantic = pytest.importorskip("pydantic")
    from yaradec.service.api import AnalysisRequest

    with pytest.raises(pydantic.ValidationError):
        AnalysisRequest.model_validate(
            {"artifact_id": str(uuid.uuid4()), "profile": "research-exhaustive"}
        )
