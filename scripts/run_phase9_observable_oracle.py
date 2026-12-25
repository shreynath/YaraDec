#!/usr/bin/env python3
"""Run an occurrence-sensitive exact YARA 4.5.8 recovery oracle."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests" / "fixtures" / "phase9_observables.yar"
OUTPUT = ROOT / "build" / "phase9" / "observable-oracle"
IMAGE = "yaradec-yara:4.5.8"


def _docker_yarac(source: Path, output: Path) -> None:
    output.unlink(missing_ok=True)
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/arm64",
            "-v",
            f"{ROOT}:/workspace",
            "-w",
            "/workspace",
            IMAGE,
            "yarac",
            f"/workspace/{source.relative_to(ROOT)}",
            f"/workspace/{output.relative_to(ROOT)}",
        ],
        check=True,
    )


def _samples() -> list[bytes]:
    return [
        b"",
        b"ababa",
        b"a1b2b",
        b"ab",
        b"Cat cat cAt concatenate",
        "xxCatyy".encode("utf-16le"),
        b"A\x00B A\x00\x00B A\x00\x00\x00B",
        bytes(value ^ 1 for value in b"key"),
        bytes(value ^ 3 for value in b"key"),
        b"aGVsbG8 amVsbG8",
        b"MARK--MARK",
        b"xMARK--MARK",
    ]


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    original = OUTPUT / "phase9-observables.original.yarc"
    recovered_source = OUTPUT / "phase9-observables.recovered.yar"
    recovered = OUTPUT / "phase9-observables.recovered.yarc"
    _docker_yarac(SOURCE, original)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "yaradec",
            "recover",
            str(original),
            "--no-llm",
            "--output",
            str(recovered_source),
        ],
        check=True,
    )
    _docker_yarac(recovered_source, recovered)
    sample_directory = OUTPUT / "samples"
    sample_directory.mkdir(exist_ok=True)
    sample_paths = []
    for index, sample in enumerate(_samples()):
        path = sample_directory / f"{index:04d}.bin"
        path.write_bytes(sample)
        sample_paths.append(path)
    completed = subprocess.run(
        [
            str(ROOT / "scripts" / "exact_scan_4_5_8.sh"),
            "--rules",
            str(original),
            "--candidate",
            str(recovered),
            *(str(path) for path in sample_paths),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    oracle: dict[str, Any] = json.loads(completed.stdout)
    comparison = oracle["comparison"]
    report = {
        "schema": "yaradec.phase9-observable-oracle/v1",
        "engine": oracle["engine"],
        "rules": 2,
        "samples": comparison["samples"],
        "agreed": comparison["agreed"],
        "agreement_rate": comparison["agreement_rate"],
        "warnings": comparison["warnings"],
        "scan_errors": comparison["scan_errors"],
        "disagreements": comparison["disagreements"],
        "covered_observables": [
            "overlapping matches",
            "greedy and ungreedy lengths",
            "alternation priority",
            "ASCII/wide/nocase variants",
            "word boundaries",
            "hex-chain gaps",
            "XOR range boundaries",
            "base64 fragments",
            "match counts, offsets, and lengths",
        ],
        "formal_equivalence": False,
    }
    (OUTPUT / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUTPUT / "exact-runtime.json").write_text(json.dumps(oracle, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    ok = (
        comparison["samples"] == comparison["agreed"]
        and comparison["warnings"] == 0
        and comparison["scan_errors"] == 0
    )
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
