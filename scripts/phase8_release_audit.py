#!/usr/bin/env python3
"""Audit the machine-readable evidence required for the Phase 8 release."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
YARA_COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"


def _load(relative: str) -> dict[str, Any]:
    return json.loads((ROOT / relative).read_text())


def _sha256(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def _workspace_revision() -> dict[str, object]:
    result = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        return {"available": True, "commit": result.stdout.strip()}
    return {
        "available": False,
        "commit": None,
        "limitation": "workspace has no .git metadata; snapshot tree hash is authoritative",
    }


def main() -> int:
    external = _load("build/external/evaluation/external-summary.json")
    exact = _load(
        "build/external/phase8-exact-runtime/exact-observable-summary.json"
    )
    crosscheck = _load(
        "build/external/phase8-exact-runtime/python-native-summary.json"
    )
    base64 = _load("build/base64-inverse/phase8-base64-inventory.json")
    independent = _load("build/independent-checker/phase8-audit.json")
    cleanroom = _load("build/cleanroom/summary.json")
    snapshot = _load("build/release/yaradec-phase8-snapshot.json")
    coverage = _load("build/external/evaluation/coverage-matrix.json")
    synthetic = _load("build/synthetic/seed-458-count-1000/quality-report.json")
    training = (ROOT / "configs/mlx_lora_qwen.yaml").read_text()

    files = external["files"]
    rules = external["rules"]
    exact_compile = external["exact_recovered_compilation"]
    checks = {
        "exact_yara_attested": exact["engine"] == {
            "name": "libyara",
            "version": "4.5.8",
            "commit": YARA_COMMIT,
            "api": "yr_rules_scan_mem",
            "fast_mode": False,
        },
        "all_rule_files_recovered": (
            files["complete_deterministic_recovery"] == 1244
            and exact_compile["verified_normalized_identity"] == 1244
        ),
        "all_rules_recovered": (
            rules["compiled_instances_including_includes"]
            == rules["recovered_instances"]
            == 28458
            and rules["unique_repository_identifier_pairs"]
            == rules["unique_identifiers_recovered"]
            == 18091
        ),
        "exact_runtime_complete": (
            exact["files"] == exact["files_with_full_agreement"] == 1244
            and exact["samples"] == exact["agreed"] == 37610
            and exact["scan_errors"] == exact["scanner_warnings"]
            == exact["disagreements"]
            == 0
        ),
        "runtime_crosscheck_complete": (
            crosscheck["files"] == crosscheck["files_with_full_agreement"] == 1244
            and crosscheck["samples"] == crosscheck["agreed"] == 37610
            and crosscheck["differences"] == 0
        ),
        "base64_candidates_verified": (
            base64["patterns_evaluated"]
            == base64["verified_canonical_equivalents"]
            == 48
            and base64["files_newly_accepted"] == 14
            and base64["source_verbatim_recoveries_claimed"] == 0
        ),
        "independent_checker_passed": (
            independent["checker_imports_yaradec"] is False
            and independent["compiled_artifacts_checked"]
            == independent["compiled_artifacts_accepted"]
            == 1250
            and independent["mutations_rejected"] == 5
            and independent["incorrect_acceptances"] == 0
        ),
        "coverage_inventory_current": (
            coverage["summary"]["decoder_implemented"] == 118
            and any(
                item["construct"] == "base64_and_base64wide_modifiers"
                and item["status"] == "verified_bounded_canonical_subset"
                for item in coverage["constructs"]
            )
        ),
        "synthetic_corpus_valid": (
            synthetic["records"] == 1000
            and synthetic["unique_source_hashes"] == 1000
            and synthetic["unique_compiled_hashes"] == 1000
            and synthetic["structure_leaks"] == []
        ),
        "training_disabled": (
            synthetic["training_authorized"] is False
            and "train: false" in training
            and snapshot["training_enabled"] is False
        ),
        "cleanroom_passed": all(
            cleanroom[key] == "passed"
            for key in ("python_tests", "ruff", "mypy", "native_oracle_fixture")
        ),
        "snapshot_hash_valid": (
            snapshot["archive_sha256"]
            == _sha256("build/release/yaradec-phase8-source.tar.gz")
            and snapshot["target"]["yara_commit"] == YARA_COMMIT
        ),
        "finite_evidence_labeled": (
            exact["formal_equivalence"] is False
            and crosscheck["formal_equivalence"] is False
            and external["formal_equivalence"] is False
        ),
    }
    inputs = [
        "build/external/evaluation/external-summary.json",
        "build/external/evaluation/coverage-matrix.json",
        "build/external/phase8-exact-runtime/exact-observable-summary.json",
        "build/external/phase8-exact-runtime/python-native-summary.json",
        "build/base64-inverse/phase8-base64-inventory.json",
        "build/independent-checker/phase8-audit.json",
        "build/cleanroom/summary.json",
        "build/release/yaradec-phase8-snapshot.json",
        "build/release/yaradec-phase8-source.tar.gz",
        "build/synthetic/seed-458-count-1000/quality-report.json",
        "configs/mlx_lora_qwen.yaml",
    ]
    report = {
        "schema": "yaradec.phase8-release-audit/v1",
        "target": {
            "yara_version": "4.5.8",
            "yara_commit": YARA_COMMIT,
            "arena_version": 21,
        },
        "workspace_revision": _workspace_revision(),
        "source_tree_sha256": snapshot["source_tree_sha256"],
        "artifact_sha256": {path: _sha256(path) for path in inputs},
        "checks": checks,
        "passed": all(checks.values()),
        "training_performed": False,
        "model_inference_performed": False,
    }
    output = ROOT / "build/reproducibility/phase8-release-audit.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
