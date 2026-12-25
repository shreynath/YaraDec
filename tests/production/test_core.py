from __future__ import annotations

import gzip
import io
import json
import struct
import tarfile
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from yaradec.production.discovery import detect_artifacts
from yaradec.production.models import Policy, Status
from yaradec.production.recovery import recover_artifact
from yaradec.production.runner import analyze_file, batch
from yaradec.production.storage import Store

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def compiled() -> bytes:
    return (ROOT / "tests/fixtures/production_namespaced.yarc").read_bytes()


def detect(data: bytes, **kwargs: int):  # type: ignore[no-untyped-def]
    return detect_artifacts(io.BytesIO(data), replace(Policy(), **kwargs))


def zip_bytes(name: str, data: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return out.getvalue()


def elf(data: bytes) -> bytes:
    header = bytearray(128)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", header, 40, 64)
    struct.pack_into("<HH", header, 58, 64, 1)
    struct.pack_into("<I", header, 68, 1)
    struct.pack_into("<QQ", header, 88, 128, len(data))
    return bytes(header) + data


def pe(data: bytes) -> bytes:
    header = bytearray(128)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 64)
    header[64:68] = b"PE\0\0"
    struct.pack_into("<H", header, 70, 1)
    struct.pack_into("<IIII", header, 96, len(data), 0x1000, len(data), 128)
    return bytes(header) + data


def macho(data: bytes) -> bytes:
    header = bytearray(184)
    header[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<II", header, 16, 1, 152)
    struct.pack_into("<II", header, 32, 0x19, 152)
    struct.pack_into("<I", header, 96, 1)
    struct.pack_into("<Q", header, 144, len(data))
    struct.pack_into("<I", header, 152, 184)
    return bytes(header) + data


def test_standalone_and_namespaces(compiled: bytes) -> None:
    report = detect(compiled)
    assert report.status == Status.SUPPORTED
    assert report.candidates[0].length == len(compiled)
    r = recover_artifact(compiled)
    assert r.status == "RECONSTRUCTED"
    assert set(r.sources) == {"alpha", "beta"}
    assert r.compiler_version is None
    assert not any(c["property"] == "runtime" for c in r.verification["checks"])


@pytest.mark.parametrize("wrap", [elf, pe, macho])
def test_declared_executable_boundaries(compiled: bytes, wrap):  # type: ignore[no-untyped-def]
    r = detect(wrap(compiled))
    assert r.status == Status.SUPPORTED
    assert len([c for c in r.candidates if c.status == Status.SUPPORTED]) == 1
    assert r.candidates[0].sha256 == detect(compiled).sha256
    padded = detect(wrap(compiled + b"padding"))
    assert padded.status != Status.SUPPORTED


def test_embedded_magic_has_no_inferred_end(compiled: bytes) -> None:
    for data in (b"prefix" + compiled, b"prefix" + compiled + b"suffix"):
        r = detect(data)
        assert r.status == Status.AMBIGUOUS
        assert r.candidates[0].length is None
        assert not r.candidates[0].data


@pytest.mark.parametrize(
    "data", [b"", b"ordinary text", b"%PDF-1.7\n", b"\x89PNG\r\n", bytes(range(256)) * 100]
)
def test_negative(data: bytes) -> None:
    assert detect(data).status == Status.ABSENT


@pytest.mark.parametrize("tail", [b"", b"\x15", b"\x15\x0c", b"\x15\xff"])
def test_truncated_headers(tail: bytes) -> None:
    assert detect(b"YARA" + tail).status == Status.CORRUPT


def test_version_is_not_release(compiled: bytes) -> None:
    data = compiled[:4] + b"\x14" + compiled[5:]
    assert detect(data).status == Status.VERSION


def test_nested_archive_lineage(compiled: bytes) -> None:
    r = detect(zip_bytes("scanner", elf(compiled)))
    assert r.status == Status.SUPPORTED
    assert r.candidates[0].container_path == ["scanner", "ELF.section[0]"]
    assert len(r.lineage) == 2
    assert detect(gzip.compress(compiled)).status == Status.SUPPORTED
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        entry = tarfile.TarInfo("rules")
        entry.size = len(compiled)
        t.addfile(entry, io.BytesIO(compiled))
    assert detect(out.getvalue()).status == Status.SUPPORTED


@pytest.mark.parametrize("name", ["../escape", "/tmp/escape", "C:\\escape", "ok/../../bad"])
def test_archive_path_rejection(name: str, compiled: bytes) -> None:
    assert detect(zip_bytes(name, compiled)).status == Status.CONTAINER


def test_symlinks_rejected(compiled: bytes) -> None:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        info = zipfile.ZipInfo("link")
        info.external_attr = 0o120777 << 16
        z.writestr(info, "../../outside")
    assert detect(out.getvalue()).status == Status.CONTAINER
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        t.addfile(info)
    assert detect(out.getvalue()).status == Status.CONTAINER


def test_limits(compiled: bytes) -> None:
    assert detect(compiled, max_input_bytes=100).status == Status.LIMIT
    assert detect(compiled, max_rules=1).status == Status.LIMIT
    assert detect(b"YARAxx" * 100, max_candidates=2).status != Status.SUPPORTED
    assert detect(zip_bytes("bomb", b"0" * 1000000)).status == Status.LIMIT
    assert detect(zip_bytes("a", zip_bytes("b", compiled)), max_depth=1).status == Status.LIMIT
    assert detect(zip_bytes("a", compiled), max_total_bytes=10).status == Status.LIMIT


def test_relocation_and_summary_corruption(compiled: bytes) -> None:
    assert detect(compiled + b"\xff" * 8).status == Status.CORRUPT
    data = bytearray(compiled)
    struct.pack_into("<Q", data, 6, 1)
    assert detect(bytes(data)).status == Status.CORRUPT


def test_persistence_resume_and_batch(tmp_path: Path, compiled: bytes) -> None:
    source = tmp_path / "arbitrary-extension"
    source.write_bytes(compiled)
    store = tmp_path / "store"
    first = analyze_file(source, store)
    assert first["recoveries"][0]["status"] == "RECONSTRUCTED"
    second = analyze_file(source, store)
    assert second["cache_hit"]
    assert first["result_id"] == second["result_id"]
    results = list(batch([source, tmp_path / "missing", source], store, workers=2))
    assert len(results) == 3
    assert sum(r["status"] == "INPUT_REJECTED" for r in results) == 1
    assert sum(r.get("cache_hit", False) for r in results) == 2
    exact = analyze_file(source, store, verify="exact")
    assert exact["result_id"] != first["result_id"]
    assert exact["recoveries"][0]["verification"]["status"] == "ISOLATION_UNAVAILABLE"
    s = Store(store)
    with pytest.raises(ValueError):
        s.get("../../passwd")
    assert (
        json.loads(s.path("results", first["result_id"]).read_bytes())["status"] == first["status"]
    )


def test_symlink_input(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"hello")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert analyze_file(link, tmp_path / "store")["status"] == "INPUT_REJECTED"
