"""Negative discovery evaluation: controlled data plus ordinary installed files."""

from __future__ import annotations

import io
import json
import random
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.production.test_core import elf, macho, pe, zip_bytes

from yaradec.production.discovery import detect_artifacts
from yaradec.production.models import Status


def main() -> None:
    rng = random.Random(45810)
    inputs = []
    for i in range(1000):
        raw = rng.randbytes(rng.randrange(0, 20000))
        inputs.append((f"random-{i}", raw, "controlled-random"))
    for i in range(100):
        inputs.extend(
            [
                (f"elf-{i}", elf(b"ordinary data " + bytes([i])), "controlled-ELF"),
                (f"pe-{i}", pe(b"ordinary data " + bytes([i])), "controlled-PE"),
                (f"macho-{i}", macho(b"ordinary data " + bytes([i])), "controlled-Mach-O"),
                (f"zip-{i}", zip_bytes("ordinary", b"Hello " + bytes([i])), "controlled-ZIP"),
                (f"text-{i}", f"incidental YARA marker {i}".encode(), "controlled-text"),
            ]
        )
    # Selected OS executables are read only, never executed or redistributed.
    for p in sorted(Path("/usr/bin").iterdir()):
        if p.is_file() and not p.is_symlink() and p.stat().st_size < 8 * 1024**2:
            inputs.append((str(p), p.read_bytes(), "installed-OS-file"))
        if sum(kind == "installed-OS-file" for _, _, kind in inputs) >= 200:
            break
    for directory, suffix in [
        (Path("/System/Library/CoreServices"), ".png"),
        (Path("/System/Library"), ".pdf"),
    ]:
        found = 0
        for p in directory.rglob("*" + suffix):
            try:
                if p.is_file() and p.stat().st_size < 8 * 1024**2:
                    inputs.append((str(p), p.read_bytes(), "installed-" + suffix))
                    found += 1
                if found >= 20:
                    break
            except OSError:
                pass
    started = time.monotonic()
    records = []
    kinds = Counter()
    statuses = Counter()
    for name, data, kind in inputs:
        report = detect_artifacts(io.BytesIO(data))
        kinds[kind] += 1
        statuses[report.status] += 1
        records.append(
            {
                "name": name,
                "sha256": report.sha256,
                "kind": kind,
                "status": report.status,
                "accepted_candidates": sum(c.status == Status.SUPPORTED for c in report.candidates),
            }
        )
    positive = []
    compiled = Path("tests/fixtures/production_namespaced.yarc").read_bytes()
    for label, wrap in [
        ("PE", pe),
        ("ELF", elf),
        ("Mach-O", macho),
        ("ZIP", lambda b: zip_bytes("rules", b)),
    ]:
        r = detect_artifacts(io.BytesIO(wrap(compiled)))
        positive.append(
            {
                "container": label,
                "found": r.status == Status.SUPPORTED,
                "boundary_exact": any(c.length == len(compiled) for c in r.candidates),
            }
        )
    report = {
        "inputs": len(inputs),
        "categories": dict(kinds),
        "statuses": dict(statuses),
        "accepted_artifact_false_positives": sum(r["accepted_candidates"] for r in records),
        "elapsed_seconds": time.monotonic() - started,
        "positive_controlled_containers": positive,
        "limitations": [
            "Controlled positive containers share test authorship with implementation.",
            "Not an independent blinded extraction cohort. No population-wide precision claim.",
        ],
        "records": records,
    }
    Path("build/phase10/negative-evaluation.json").write_text(json.dumps(report, indent=2) + "\n")
    print({k: v for k, v in report.items() if k != "records"})


if __name__ == "__main__":
    main()
