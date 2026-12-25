#!/usr/bin/env python3
"""Seal the blind frozen-Phase-8 holdout result before source inspection."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVALUATION = ROOT / "build/phase9/holdout/frozen-phase8-first-pass"
RUNTIME = ROOT / "build/phase9/holdout/frozen-phase8-exact-runtime"
OUTPUT = ROOT / "build/phase9/holdout/FROZEN_PHASE8_FIRST_PASS_LOCK.json"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree(root: Path) -> dict[str, Any]:
    records = []
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix()
        file_hash = _sha256(path)
        records.append({"path": relative, "size": path.stat().st_size, "sha256": file_hash})
        digest.update(relative.encode())
        digest.update(b"\0")
        digest.update(file_hash.encode())
        digest.update(b"\n")
    return {
        "root": str(root.relative_to(ROOT)),
        "file_count": len(records),
        "tree_sha256": digest.hexdigest(),
        "files": records,
    }


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _make_read_only(root: Path) -> None:
    for path in sorted(root.rglob("*"), reverse=True):
        mode = path.stat().st_mode
        if path.is_dir():
            path.chmod((mode & ~0o222) | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        else:
            path.chmod(mode & ~0o222)
    root.chmod(root.stat().st_mode & ~0o222)


def main() -> int:
    if OUTPUT.exists():
        raise SystemExit(f"refusing to overwrite frozen first-pass lock: {OUTPUT}")
    summary = json.loads((EVALUATION / "external-summary.json").read_text())
    runtime = json.loads((RUNTIME / "exact-observable-summary.json").read_text())
    records = _jsonl(EVALUATION / "external-records.jsonl")
    repositories: dict[str, Counter[str]] = defaultdict(Counter)
    for record in records:
        counter = repositories[str(record["repository"])]
        counter["collected"] += 1
        counter["compiler_compatible"] += int(record["status"] == "compiled")
        counter["compiler_incompatible"] += int(record["status"] != "compiled")
        counter["empty_artifact"] += int(
            record.get("evaluation_status") == "empty_compiled_artifact"
        )
        counter["complete_recovery"] += int(
            record.get("evaluation_status") == "verified_normalized_identity"
        )
        counter["unresolved"] += int(record.get("evaluation_status") == "unresolved")
        counter["pipeline_failure"] += int(
            record.get("evaluation_status") == "pipeline_failure"
        )
        counter["rule_instances"] += int(record.get("rule_count", 0))
        counter["recovered_rule_instances"] += int(record.get("rules_recovered", 0))
    evaluation_tree = _tree(EVALUATION)
    runtime_tree = _tree(RUNTIME)
    freeze = json.loads(
        (ROOT / "build/phase9/frozen-phase8/verification.json").read_text()
    )
    report = {
        "schema": "yaradec.phase9-frozen-first-pass-lock/v1",
        "created_on": "2026-11-16",
        "cohort": "phase9-independent-holdout",
        "implementation": {
            "name": "frozen-phase8",
            "source_tree_sha256": freeze["source_tree_sha256"],
            "archive_sha256": freeze["archive_sha256"],
            "image": freeze["image"],
            "image_id": freeze["image_id"],
            "active_source_tree_mounted": False,
        },
        "protocol": {
            "rule_source_mounted_during_recovery": False,
            "blind_placeholder_sources": True,
            "posthoc_source_labels_present": False,
            "first_pass_may_be_overwritten": False,
            "training_performed": False,
            "model_inference_performed": False,
        },
        "summary": summary,
        "exact_runtime": runtime,
        "repositories": {
            name: dict(sorted(counter.items()))
            for name, counter in sorted(repositories.items())
        },
        "evaluation_tree": evaluation_tree,
        "runtime_tree": runtime_tree,
        "holdout_config_sha256": _sha256(ROOT / "configs/phase9_holdout_sources.json"),
        "passed": (
            summary["verified_complete_files"] == 972
            and runtime["files_with_full_agreement"] == 972
            and runtime["samples"] == runtime["agreed"] == 22825
        ),
    }
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    _make_read_only(EVALUATION)
    _make_read_only(RUNTIME)
    os.chmod(OUTPUT, OUTPUT.stat().st_mode & ~0o222)
    print(
        json.dumps(
            {
                "schema": report["schema"],
                "passed": report["passed"],
                "implementation": report["implementation"],
                "repositories": report["repositories"],
                "evaluation_tree_sha256": evaluation_tree["tree_sha256"],
                "runtime_tree_sha256": runtime_tree["tree_sha256"],
            },
            indent=2,
        )
    )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
