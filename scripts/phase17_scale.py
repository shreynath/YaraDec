"""Measure compact relocation decoding on synthetic arenas.

These files are generated here. They are not independently distributed artifacts.
"""

from __future__ import annotations

import array
import json
import resource
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from yaradec.binary.format import COMPILED_SECTION_COUNT, HEADER_SIZE, SECTION_ENTRY_SIZE  # noqa: E402
from yaradec.binary.parser import parse_compiled_file  # noqa: E402
from yaradec.errors import FormatError, ResourceLimit  # noqa: E402
from yaradec.limits import LARGE_ARTIFACT, RESEARCH_EXHAUSTIVE, STANDARD  # noqa: E402


def rss() -> int:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)


def synthetic(count: int) -> bytes:
    sections = [b""] * COMPILED_SECTION_COUNT
    sections[5] = b"\xff" * 8
    sections[11] = struct.pack("<III", 0, 0, 0)
    header = struct.pack("<4sBB", b"YARA", 21, COMPILED_SECTION_COUNT)
    cursor = HEADER_SIZE + COMPILED_SECTION_COUNT * SECTION_ENTRY_SIZE
    table = bytearray()
    body = bytearray()
    for section in sections:
        table += struct.pack("<QI", cursor, len(section))
        body += section
        cursor += len(section)
    tail = array.array("I")
    tail.extend([5, 0] * count)
    return bytes(header + table + body + tail.tobytes())


def object_baseline(count: int) -> dict[str, int | float]:
    """Cost of one Python object per relocation, without changing the parser."""
    start_rss = rss()
    started = time.perf_counter()
    items = [(5, 0, index * 8) for index in range(count)]
    elapsed = time.perf_counter() - started
    return {
        "relocations": count,
        "objects": len(items),
        "seconds": elapsed,
        "rss_after_bytes": rss(),
        "rss_before_bytes": start_rss,
    }


def parse_case(count: int, *, file_limit: int, reloc_limit: int) -> dict[str, object]:
    data = synthetic(count)
    before = rss()
    started = time.perf_counter()
    try:
        arena = parse_compiled_file(
            data, max_file_bytes=file_limit, max_relocations=reloc_limit
        )
    except (FormatError, ResourceLimit, ValueError) as exc:
        return {
            "relocations": count,
            "file_bytes": len(data),
            "status": type(exc).__name__,
            "error": str(exc),
            "seconds": time.perf_counter() - started,
            "peak_rss_bytes": rss(),
            "rss_before_bytes": before,
        }
    elapsed = time.perf_counter() - started
    unique = not arena.relocations.has_duplicate_sites()
    return {
        "relocations": len(arena.relocations),
        "file_bytes": len(data),
        "status": "parsed",
        "duplicate_sites": not unique,
        "code_sites": len(arena.reloc_sites(6)),
        "seconds": elapsed,
        "peak_rss_bytes": rss(),
        "rss_before_bytes": before,
        "structural_validation": "relocation-sites-and-targets",
    }


def main() -> None:
    sizes = [100_000, 500_000, 1_000_000, 2_000_000]
    report = {
        "schema": "yaradec.phase17-scale/v1",
        "kind": "synthetic-controlled-fixtures",
        "independently_distributed": False,
        "object_baseline": [object_baseline(100_000), object_baseline(500_000)],
        "standard": [
            parse_case(
                size,
                file_limit=STANDARD.max_file_bytes,
                reloc_limit=STANDARD.max_relocations,
            )
            for size in sizes
        ],
        "large_artifact": [
            parse_case(
                size,
                file_limit=LARGE_ARTIFACT.max_file_bytes,
                reloc_limit=LARGE_ARTIFACT.max_relocations,
            )
            for size in sizes
        ],
        "research_exhaustive_above_large": parse_case(
            4_000_001,
            file_limit=RESEARCH_EXHAUSTIVE.max_file_bytes,
            reloc_limit=RESEARCH_EXHAUSTIVE.max_relocations,
        ),
        "malformed": {},
    }
    broken = synthetic(8)
    broken = broken[:-8] + struct.pack("<II", 99, 0)
    started = time.perf_counter()
    try:
        parse_compiled_file(broken)
        report["malformed"] = {"status": "unexpected-accept"}
    except FormatError as exc:
        report["malformed"] = {
            "status": "rejected",
            "error": str(exc),
            "seconds": time.perf_counter() - started,
        }
    out = ROOT / "build/phase17/scale.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
