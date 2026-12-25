#!/usr/bin/env python3
"""Consolidate Phase 9 evidence without replacing frozen first-pass results."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build" / "reproducibility" / "phase9-release-audit.json"
YARA_COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"


def _json(path: str) -> dict[str, Any]:
    return json.loads((ROOT / path).read_text())


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree_hash() -> str:
    digest = hashlib.sha256()
    roots = ["src", "tests", "scripts", "configs", "docs", "research", "native", "docker"]
    for name in roots:
        for path in sorted(item for item in (ROOT / name).rglob("*") if item.is_file()):
            if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo", ".yarc"}:
                continue
            digest.update(path.relative_to(ROOT).as_posix().encode())
            digest.update(b"\0")
            digest.update(path.read_bytes())
    for name in ["README.md", "pyproject.toml", "requirements-lock.txt"]:
        path = ROOT / name
        digest.update(name.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
    return digest.hexdigest()


def main() -> int:
    frozen = _json("build/phase9/frozen-phase8/verification.json")
    holdout = _json("build/phase9/reports/holdout-summary.json")
    independent = _json("build/phase9/independent-verifier/report.json")
    mutation = _json("build/mutation-audit/mutation-audit.json")
    robustness = _json("build/phase9/robustness/report.json")
    observable = _json("build/phase9/observable-oracle/report.json")
    control = _json("build/phase9/control-flow/report.json")
    opcode = _json("build/phase9/opcode-investigation/opcode-investigation.json")
    prior = _json("build/phase9/prior-work/report.json")
    first = holdout["frozen_phase8"]
    after = holdout["post_adaptation"]
    checks = {
        "frozen_phase8_verified": frozen["passed"] is True,
        "frozen_hashes_match_reported": (
            frozen["source_tree_sha256"]
            == "d7ffb3d73db26affccd79413b9aec9b2815f39792f436c5ed6182d7f910667ca"
            and frozen["archive_sha256"]
            == "0a4f66b8e04f51085864c87caef83af27c0b808b9e3d82898133a08004e0a379"
        ),
        "first_pass_lock_present": (
            ROOT / "build/phase9/holdout/FROZEN_PHASE8_FIRST_PASS_LOCK.json"
        ).is_file(),
        "first_pass_preserved": (
            first["files"]["complete_deterministic_recovery"] == 972
            and first["rules"]["recovered_instances"] == 2852
            and first["exact_runtime"]["agreed"] == first["exact_runtime"]["samples"] == 22825
        ),
        "post_adaptation_separate": (
            after["files"]["complete_deterministic_recovery"] == 974
            and after["rules"]["recovered_instances"] == 2854
            and after["exact_runtime"]["agreed"] == after["exact_runtime"]["samples"] == 22889
        ),
        "independent_condition_identity": all(
            item["condition_identical"] == item["accepted_pairs"]
            for item in independent["evaluations"]
        ),
        "independent_discrepancies_preserved": all(
            item["selected_structure_identical"] == item["accepted_pairs"] - 2
            for item in independent["evaluations"]
        ),
        "mutation_expectations_met": (
            mutation["cases"] == mutation["expectations_met"] == 20
            and mutation["expectation_failures"] == 0
        ),
        "malformed_safe": (
            robustness["malformed"]["primary_rejected"] == 10
            and robustness["malformed"]["primary_crashes"] == 0
            and robustness["malformed"]["primary_timeouts"] == 0
        ),
        "stress_recovered": robustness["stress"]["compiled"]
        == robustness["stress"]["recovered"]
        == 4,
        "observable_oracle_passed": observable["samples"] == observable["agreed"] == 12,
        "control_flow_passed": (
            all(control["structural"].values())
            and control["runtime"]["samples"] == control["runtime"]["agreed"] == 6
        ),
        "opcode_investigation_passed": (
            opcode["newly_reconstructed"] == 4
            and opcode["remaining_decoded_only"] == 7
            and opcode["all_structural_gates_passed"] is True
        ),
        "prior_work_incompatibility_executed": (
            prior["execution"]["returncode"] == 2
            and prior["comparison_outcome"] == "format_incompatible"
        ),
        "no_model_or_training": (
            holdout["model_inference_performed"] is False
            and holdout["training_performed"] is False
            and opcode["model_inference_performed"] is False
            and opcode["training_performed"] is False
        ),
    }
    git = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    report = {
        "schema": "yaradec.phase9-release-audit/v1",
        "target": {"yara_version": "4.5.8", "commit": YARA_COMMIT, "arena_version": 21},
        "source_tree_sha256": _tree_hash(),
        "git": {
            "available": git.returncode == 0,
            "commit": git.stdout.strip() if git.returncode == 0 else None,
            "proposal_only": git.returncode != 0,
        },
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "dependencies": {
                name: importlib.metadata.version(name)
                for name in ("pytest", "ruff", "mypy", "yara-python")
            },
        },
        "dependency_lock_sha256": _sha256(ROOT / "requirements-lock.txt"),
        "evidence_sha256": {
            path: _sha256(ROOT / path)
            for path in [
                "configs/phase9_holdout_sources.json",
                "build/phase9/reports/holdout-summary.json",
                "build/phase9/independent-verifier/report.json",
                "build/mutation-audit/mutation-audit.json",
                "build/phase9/robustness/report.json",
                "build/phase9/observable-oracle/report.json",
                "build/phase9/control-flow/report.json",
                "build/phase9/opcode-investigation/opcode-investigation.json",
                "build/phase9/prior-work/report.json",
            ]
        },
        "checks": checks,
        "passed": all(checks.values()),
        "reported_test_execution": {
            "pytest": "79 passed",
            "ruff": "passed",
            "mypy": "passed",
            "upstream_yara": "19/19 passed",
            "exact_fixture_workflow": "passed",
        },
        "model_inference_performed": False,
        "training_performed": False,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
