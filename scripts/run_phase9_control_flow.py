#!/usr/bin/env python3
"""Compile, recover, and validate the adversarial Phase 9 control-flow fixture."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from yaradec.evaluation.external import (
    _normalized_ir,
    _normalized_patterns,
    _normalized_rules,
)
from yaradec.pipeline import recover_bytes

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests" / "fixtures" / "phase9_control_flow.yar"
OUTPUT = ROOT / "build" / "phase9" / "control-flow"
IMAGE = "yaradec-yara:4.5.8"


def _compile(source: Path, output: Path) -> None:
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


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    original = OUTPUT / "control-flow.original.yarc"
    recovered_source = OUTPUT / "control-flow.recovered.yar"
    recovered = OUTPUT / "control-flow.recovered.yarc"
    _compile(SOURCE, original)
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
    _compile(recovered_source, recovered)
    left = recover_bytes(original.read_bytes(), retain_pattern_evidence=False)
    right = recover_bytes(recovered.read_bytes(), retain_pattern_evidence=False)
    sample_directory = OUTPUT / "samples"
    sample_directory.mkdir(exist_ok=True)
    samples = [b"", b"ABC", b"AAA", b"BBB", b"\x00\x00\x00", b"AB"]
    sample_paths = []
    for index, content in enumerate(samples):
        path = sample_directory / f"{index:04d}.bin"
        path.write_bytes(content)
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
    oracle = json.loads(completed.stdout)
    opcodes = Counter(instruction.name for instruction in left.instructions)
    report = {
        "schema": "yaradec.phase9-control-flow/v1",
        "target": oracle["engine"],
        "rules": len(left.outcomes),
        "structural": {
            "condition_instructions_identical": _normalized_rules(left)
            == _normalized_rules(right),
            "typed_ir_identical": _normalized_ir(left) == _normalized_ir(right),
            "patterns_identical": _normalized_patterns(left)
            == _normalized_patterns(right),
        },
        "runtime": oracle["comparison"],
        "opcodes": dict(sorted(opcodes.items())),
        "constructs": [
            "nested integer-range iteration",
            "loop backedges and exits",
            "multiple boolean merges",
            "defined-value propagation",
            "integer-to-float conversion",
            "module call overload",
            "rule reference",
            "located quantified string set",
        ],
        "formal_equivalence": False,
    }
    (OUTPUT / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (OUTPUT / "exact-runtime.json").write_text(json.dumps(oracle, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    passed = all(report["structural"].values()) and oracle["comparison"]["agreed"] == len(
        samples
    )
    return 0 if passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
