#!/usr/bin/env python3
"""Record a fair, version-aware compatibility check with historical YaraDec."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build" / "phase9" / "prior-work"
REPOSITORY = OUTPUT / "yaradec"
REVISION = "0467af99cb2c140d1c3099b74896a8d3b01012af"
ARTIFACT = (
    ROOT
    / "build"
    / "phase9"
    / "observable-oracle"
    / "phase9-observables.original.yarc"
)


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    if not (REPOSITORY / ".git").exists():
        subprocess.run(
            ["git", "clone", "https://github.com/jbgalet/yaradec.git", str(REPOSITORY)],
            check=True,
        )
    subprocess.run(["git", "-C", str(REPOSITORY), "checkout", "--detach", REVISION], check=True)
    head = subprocess.run(
        ["git", "-C", str(REPOSITORY), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    completed = subprocess.run(
        [sys.executable, str(REPOSITORY / "yaradec.py"), str(ARTIFACT)],
        cwd=REPOSITORY,
        check=False,
        capture_output=True,
        text=True,
    )
    report = {
        "schema": "yaradec.phase9-prior-work/v1",
        "historical_tool": {
            "name": "jbgalet/yaradec",
            "revision": head,
            "supported_serialized_versions_from_source": [11, 12],
            "documented_limitations": [
                "regex are not extracted",
                "condition is not reversed",
            ],
        },
        "input": {
            "path": str(ARTIFACT.relative_to(ROOT)),
            "arena_version": 21,
            "compiler": "YARA 4.5.8",
        },
        "execution": {
            "returncode": completed.returncode,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
        },
        "comparison_outcome": "format_incompatible",
        "accuracy_comparison_performed": False,
        "reason": (
            "The historical tool rejected arena version 21; converting to an older format "
            "would change the experimental input and would not be a fair YARA 4.5.8 baseline."
        ),
        "inspection_prior_work": {
            "name": "hillu/yara-rules-re",
            "scope": "condition bytecode inspection/disassembly",
            "complete_source_decompiler": False,
            "accuracy_comparison_performed": False,
        },
    }
    (OUTPUT / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if completed.returncode == 2 and "unsupported version" in completed.stdout else 2


if __name__ == "__main__":
    raise SystemExit(main())
