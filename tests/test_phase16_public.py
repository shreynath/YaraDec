from __future__ import annotations

import stat
import zipfile
from pathlib import Path

import pytest
from scripts.phase16_acquire_public import arena_facts, safe_zip


def make_archive(path: Path, name: str, data: bytes = b"YARA\x15\x0c") -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(name, data)
    return path


def test_arena_facts_distinguishes_exact_target_header() -> None:
    compatible = arena_facts(b"YARA\x15\x0c" + b"\x00" * 32)
    legacy = arena_facts(b"YARA\x4c\x7a" + b"\x00" * 32)
    unknown = arena_facts(b"not-yara")

    assert compatible["yara_4_5_8_compatible_header"] is True
    assert compatible["arena_version"] == 21
    assert compatible["section_count"] == 12
    assert legacy["detected_format"] == "classic-yara-arena"
    assert legacy["yara_4_5_8_compatible_header"] is False
    assert unknown["detected_format"] == "unknown"


def test_safe_zip_accepts_bounded_regular_member(tmp_path: Path) -> None:
    with zipfile.ZipFile(make_archive(tmp_path / "ok.zip", "pkg/rules.yarc")) as archive:
        safe_zip(archive)


@pytest.mark.parametrize("name", ["../escape.yarc", "/absolute.yarc", "C:/drive.yarc"])
def test_safe_zip_rejects_unsafe_paths(tmp_path: Path, name: str) -> None:
    with zipfile.ZipFile(make_archive(tmp_path / "bad.zip", name)) as archive:
        with pytest.raises(ValueError, match="unsafe archive member"):
            safe_zip(archive)


def test_safe_zip_rejects_symbolic_links(tmp_path: Path) -> None:
    path = tmp_path / "link.zip"
    info = zipfile.ZipInfo("pkg/rules.yarc")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(info, "target")
    with zipfile.ZipFile(path) as archive:
        with pytest.raises(ValueError, match="linked archive member"):
            safe_zip(archive)
