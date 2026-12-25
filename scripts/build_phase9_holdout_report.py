#!/usr/bin/env python3
"""Build the post-hoc Phase 9 holdout, failure, and deduplication report."""

from __future__ import annotations

import csv
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIRST_PASS = ROOT / "build/phase9/holdout/frozen-phase8-first-pass"
FIRST_RUNTIME = ROOT / "build/phase9/holdout/frozen-phase8-exact-runtime"
POST = ROOT / "build/phase9/holdout/phase9-post-adaptation"
POST_RUNTIME = ROOT / "build/phase9/holdout/phase9-post-adaptation-exact-runtime"
SOURCES = ROOT / "build/phase9/holdout/sources"
OUTPUT = ROOT / "build/phase9/reports/holdout-summary.json"
DEDUP_OUTPUT = ROOT / "build/phase9/reports/holdout-deduplication.jsonl"

SOURCE_DIRECTORY = {
    "trellix-atr": "trellix",
    "ditekshen": "ditekshen/yara",
    "sekoia-community": "sekoia/yara_rules",
    "volexity": "volexity",
    "google-gcti": "gcti/YARA",
    "eset-malware-ioc": "eset",
}


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _wilson(successes: int, trials: int) -> dict[str, float | int]:
    if trials == 0:
        return {"successes": successes, "trials": trials, "low": 0.0, "high": 0.0}
    z = 1.959963984540054
    proportion = successes / trials
    denominator = 1 + z * z / trials
    center = (proportion + z * z / (2 * trials)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / trials + z * z / (4 * trials * trials)
        )
        / denominator
    )
    return {
        "successes": successes,
        "trials": trials,
        "estimate": proportion,
        "low": max(0.0, center - margin),
        "high": min(1.0, center + margin),
    }


def _read_manifest(root: Path) -> list[dict[str, str]]:
    rows = []
    for manifest in sorted(root.glob("*/compile-manifest.tsv")):
        with manifest.open(newline="") as handle:
            rows.extend(csv.DictReader(handle, delimiter="\t"))
    return rows


def _canonical_hashes(root: Path) -> dict[str, list[str]]:
    hashes: dict[str, list[str]] = defaultdict(list)
    recovered = root / "recovered"
    if not recovered.is_dir():
        return hashes
    for path in recovered.glob("*.yar"):
        hashes[_sha256(path)].append(path.stem)
    return hashes


def _normalized_source_hash(path: Path) -> str:
    source = path.read_text(encoding="utf-8", errors="replace")
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    source = re.sub(r"//[^\n]*", "", source)
    source = re.sub(r"\s+", "", source)
    return hashlib.sha256(source.encode()).hexdigest()


def _pattern_counts(records: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    totals: dict[str, Counter[str]] = defaultdict(Counter)
    for record in records:
        repository = str(record["repository"])
        for rule in record.get("rules", []):
            for pattern in rule.get("patterns", []):
                family = str(pattern.get("family"))
                totals[repository][f"{family}_observed"] += 1
                totals[repository][f"{family}_recovered"] += int(
                    bool(pattern.get("recovered"))
                )
    return {name: dict(sorted(counts.items())) for name, counts in sorted(totals.items())}


def main() -> int:
    config = json.loads((ROOT / "configs/phase9_holdout_sources.json").read_text())
    lock = json.loads(
        (ROOT / "build/phase9/holdout/FROZEN_PHASE8_FIRST_PASS_LOCK.json").read_text()
    )
    first_summary = json.loads((FIRST_PASS / "external-summary.json").read_text())
    first_runtime = json.loads((FIRST_RUNTIME / "exact-observable-summary.json").read_text())
    post_summary = json.loads((POST / "external-summary.json").read_text())
    post_runtime = json.loads((POST_RUNTIME / "exact-observable-summary.json").read_text())
    cross_runtime = json.loads((POST_RUNTIME / "python-native-summary.json").read_text())
    first_records = _jsonl(FIRST_PASS / "external-records.jsonl")
    post_records = _jsonl(POST / "external-records.jsonl")
    prior_records = _jsonl(ROOT / "build/external/evaluation/external-records.jsonl")
    prior_by_id = {str(record["id"]): record for record in prior_records}
    prior_rows = _read_manifest(ROOT / "build/external/evaluation")
    holdout_rows = _read_manifest(FIRST_PASS)
    prior_source_hashes = {row["source_sha256"] for row in prior_rows}
    prior_compiled: dict[str, list[str]] = defaultdict(list)
    for path in (ROOT / "build/external/evaluation").glob("*/compiled/*.yarc"):
        record = prior_by_id.get(path.stem)
        label = (
            f"{record['repository']}:{record['path']}"
            if record is not None
            else path.stem
        )
        prior_compiled[_sha256(path)].append(label)
    prior_canonical = _canonical_hashes(ROOT / "build/external/evaluation")
    holdout_canonical = _canonical_hashes(FIRST_PASS)
    canonical_by_id = {
        identifier: digest
        for digest, identifiers in holdout_canonical.items()
        for identifier in identifiers
    }
    posthoc_rows = []
    direct_source = 0
    normalized_source_seen: dict[str, list[str]] = defaultdict(list)
    exact_compiled = 0
    canonical_duplicate = 0
    for row in holdout_rows:
        repository = row["repository"]
        source = SOURCES / SOURCE_DIRECTORY[repository] / row["path"]
        normalized = _normalized_source_hash(source)
        normalized_source_seen[normalized].append(row["id"])
        source_duplicate = row["source_sha256"] in prior_source_hashes
        direct_source += int(source_duplicate)
        compiled_path = FIRST_PASS / repository / "compiled" / f"{row['id']}.yarc"
        compiled_hash = _sha256(compiled_path) if compiled_path.is_file() else None
        compiled_matches = prior_compiled.get(compiled_hash or "", [])
        compiled_duplicate = bool(compiled_matches)
        exact_compiled += int(compiled_duplicate)
        canonical_hash = canonical_by_id.get(row["id"])
        canonical_ids = prior_canonical.get(canonical_hash or "", [])
        canonical_matches = [
            f"{prior_by_id[item]['repository']}:{prior_by_id[item]['path']}"
            for item in canonical_ids
            if item in prior_by_id
        ]
        canonical_match = bool(canonical_matches)
        canonical_duplicate += int(canonical_match)
        posthoc_rows.append(
            {
                "id": row["id"],
                "repository": repository,
                "path": row["path"],
                "source_sha256": row["source_sha256"],
                "normalized_source_sha256": normalized,
                "compiled_sha256": compiled_hash,
                "canonical_recovery_sha256": canonical_hash,
                "duplicate_of_development_source": source_duplicate,
                "duplicate_of_development_compiled_binary": compiled_duplicate,
                "canonical_duplicate_of_development_recovery": canonical_match,
                "development_compiled_matches": sorted(compiled_matches),
                "development_canonical_matches": sorted(canonical_matches),
                "authorship_classification": (
                    "direct_or_canonical_duplicate"
                    if source_duplicate or compiled_duplicate or canonical_match
                    else "no_detected_direct_or_canonical_duplicate"
                ),
            }
        )
    DEDUP_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    DEDUP_OUTPUT.write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in posthoc_rows)
    )
    failures = []
    for record in first_records:
        if record.get("evaluation_status") == "verified_normalized_identity":
            continue
        category = "A_malformed_or_incompatible_input"
        if record.get("evaluation_status") == "unresolved":
            category = "E_pattern_graph_reconstruction_failure"
        elif "undefined identifier" in str(record.get("compiler_error")):
            category = "I_unsupported_environment_or_module_dependency"
        failures.append(
            {
                "id": record["id"],
                "repository": record["repository"],
                "path": record["path"],
                "artifact_sha256": (
                    _sha256(
                        FIRST_PASS
                        / str(record["repository"])
                        / "compiled"
                        / f"{record['id']}.yarc"
                    )
                    if record["status"] == "compiled"
                    else None
                ),
                "first_pass_status": record["evaluation_status"],
                "category": category,
                "diagnostic": record.get("compiler_error") or record.get("failure_category"),
                "represented_in_phase8_regressions": False,
                "post_adaptation_status": next(
                    (
                        item["evaluation_status"]
                        for item in post_records
                        if item["id"] == record["id"]
                    ),
                    None,
                ),
            }
        )
    compatible = int(first_summary["files"]["compiler_compatible"])
    recovered = int(first_summary["verified_complete_files"])
    collected = int(first_summary["files"]["collected"])
    report = {
        "schema": "yaradec.phase9-holdout-report/v1",
        "cohort": config,
        "protocol": lock["protocol"],
        "frozen_phase8": {
            "implementation": lock["implementation"],
            "files": first_summary["files"],
            "rules": first_summary["rules"],
            "exact_recompilation": first_summary["exact_recovered_compilation"],
            "exact_runtime": first_runtime,
            "repositories": lock["repositories"],
            "pattern_families": _pattern_counts(first_records),
            "compiler_compatibility_wilson_95": _wilson(compatible, collected),
            "complete_recovery_wilson_95": _wilson(recovered, compatible),
            "confidence_interval_warning": (
                "file-level Wilson intervals are descriptive only; files within a "
                "repository are correlated and are not draws from all YARA rules"
            ),
        },
        "post_adaptation": {
            "files": post_summary["files"],
            "rules": post_summary["rules"],
            "exact_recompilation": post_summary["exact_recovered_compilation"],
            "exact_runtime": post_runtime,
            "pattern_families": _pattern_counts(post_records),
            "adaptation": (
                "source-verified recovery of literal verifier fragments in unbounded "
                "hex chains; first-pass artifacts were not modified"
            ),
        },
        "python_native_crosscheck": cross_runtime,
        "failures": failures,
        "deduplication": {
            "development_files_compared": len(prior_rows),
            "holdout_files_compared": len(holdout_rows),
            "exact_source_duplicates": direct_source,
            "exact_compiled_binary_duplicates": exact_compiled,
            "canonical_recovery_duplicates": canonical_duplicate,
            "within_holdout_normalized_source_duplicate_groups": sum(
                len(ids) > 1 for ids in normalized_source_seen.values()
            ),
            "method_limitations": (
                "exact source, exact compiled binary, and canonical recovered-source "
                "hashes detect direct/canonical duplication; absence of a match does "
                "not prove independent authorship or exclude a derivative rule"
            ),
            "records": str(DEDUP_OUTPUT.relative_to(ROOT)),
        },
        "training_performed": False,
        "model_inference_performed": False,
        "formal_equivalence": False,
    }
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            {
                "frozen_files": report["frozen_phase8"]["files"],
                "post_files": report["post_adaptation"]["files"],
                "failures": failures,
                "deduplication": report["deduplication"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
