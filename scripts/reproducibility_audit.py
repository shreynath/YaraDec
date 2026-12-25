#!/usr/bin/env python3
"""Audit Phase 7 provenance, corpus completeness, and evaluation isolation."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    external_root = ROOT / "build" / "external" / "evaluation"
    records = _jsonl(external_root / "external-records.jsonl")
    source_config = json.loads((ROOT / "configs" / "external_sources.json").read_text())
    revisions = {item["name"]: item["revision"] for item in source_config["sources"]}
    compiled_rows = []
    for path in sorted(external_root.glob("*/compile-manifest.tsv")):
        header, *lines = path.read_text().splitlines()
        names = header.split("\t")
        compiled_rows.extend(dict(zip(names, line.split("\t"))) for line in lines)
    quality = json.loads(
        (ROOT / "build/synthetic/seed-458-count-1000/quality-report.json").read_text()
    )
    ids = [str(item["id"]) for item in records]
    recovered_ids = {
        path.stem for path in (external_root / "recovered").glob("*.yar")
    }
    accepted_ids = {
        str(item["id"])
        for item in records
        if item.get("evaluation_status") == "verified_normalized_identity"
    }
    checks = {
        "record_ids_unique": len(ids) == len(set(ids)),
        "all_manifest_rows_accounted_for": len(compiled_rows) == len(records) == 1321,
        "compatible_denominator_preserved": sum(
            row.get("status") == "compiled" for row in compiled_rows
        )
        == 1250,
        "corpus_revisions_match_config": all(
            row.get("revision") == revisions.get(row.get("repository"))
            for row in compiled_rows
        ),
        "recovery_never_used_source_hint": all(
            item.get("source_used_by_recovery") is False for item in records
        ),
        "recovered_outputs_have_records": recovered_ids <= set(ids),
        "accepted_outputs_complete": accepted_ids <= recovered_ids,
        "synthetic_structure_splits_disjoint": quality["structure_leaks"] == [],
        "synthetic_sources_unique": quality["unique_source_hashes"]
        == quality["records"],
        "synthetic_binaries_unique": quality["unique_compiled_hashes"]
        == quality["records"],
        "training_disabled": quality["training_authorized"] is False,
        "frozen_phase6_baseline_present": (
            ROOT / "build/external/baselines/phase7-1229/external-summary.json"
        ).is_file(),
    }
    report: dict[str, Any] = {
        "schema_version": 1,
        "audit": "phase7_clean_room_reproducibility",
        "target": {
            "yara_version": "4.5.8",
            "yara_commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
            "docker_image": "yaradec-yara:4.5.8",
        },
        "workspace_revision": _workspace_revision(),
        "source_tree_sha256": _tree_hash(
            [ROOT / "src", ROOT / "tests", ROOT / "scripts", ROOT / "configs"]
        ),
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "machine": platform.machine(),
            "dependencies": {
                name: importlib.metadata.version(name)
                for name in ("pytest", "ruff", "mypy", "yara-python")
            },
            "variables": {
                name: os.environ.get(name)
                for name in ("PYTHONHASHSEED", "OLLAMA_HOST")
            },
        },
        "external_sources": source_config["sources"],
        "dataset_hashes": {
            str(path.relative_to(ROOT)): _sha256(path)
            for path in (
                ROOT / "configs/external_sources.json",
                ROOT / "build/external/baselines/phase7-1229/external-summary.json",
                external_root / "external-summary.json",
                ROOT / "build/synthetic/seed-458-count-1000/quality-report.json",
                ROOT / "build/synthetic/seed-458-count-1000/generation.jsonl",
            )
        },
        "configuration": {
            "synthetic_seed": 458,
            "synthetic_records": quality["records"],
            "external_records": len(records),
            "external_statuses": dict(
                sorted(Counter(str(item["evaluation_status"]) for item in records).items())
            ),
            "behavior_sample_cap_per_file": 32,
            "training_performed": False,
            "model_inference_performed": False,
        },
        "checks": checks,
        "passed": all(checks.values()),
        "commands": [
            "bash scripts/verify_yara_4_5_8.sh",
            ".venv/bin/pytest -q",
            ".venv/bin/ruff check src tests scripts/build_mutation_audit.py "
            "scripts/reproducibility_audit.py",
            ".venv/bin/mypy src",
            ".venv/bin/yaradec external-analyze build/external/evaluation build/external/sources",
            "docker run --rm -v $PWD:/workspace -w /workspace "
            "yaradec-yara:4.5.8 bash scripts/compile_external_recoveries.sh "
            "/workspace/build/external/evaluation",
            ".venv/bin/yaradec external-finalize build/external/evaluation",
            ".venv/bin/yaradec external-behavior build/external/evaluation",
            ".venv/bin/yaradec external-observables build/external/evaluation",
            "bash scripts/run_mutation_audit.sh",
        ],
    }
    output = ROOT / "build/reproducibility/phase7-audit.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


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
        "limitation": "workspace has no .git metadata; source_tree_sha256 is recorded instead",
    }


def _tree_hash(roots: list[Path]) -> str:
    digest = hashlib.sha256()
    for root in roots:
        for path in sorted(item for item in root.rglob("*") if item.is_file()):
            if "__pycache__" in path.parts:
                continue
            digest.update(str(path.relative_to(ROOT)).encode())
            digest.update(b"\0")
            digest.update(path.read_bytes())
    return digest.hexdigest()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == "__main__":
    raise SystemExit(main())
