#!/usr/bin/env python3
"""Attribute verified file deltas without treating overlapping features as additive."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def _jsonl(path: Path) -> dict[str, dict[str, Any]]:
    return {
        str(record["id"]): record
        for line in path.read_text().splitlines()
        if line
        for record in [json.loads(line)]
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline", type=Path)
    parser.add_argument("current", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    baseline = _jsonl(args.baseline / "external-records.jsonl")
    current = _jsonl(args.current / "external-records.jsonl")
    inventory = json.loads((args.baseline / "failure-inventory.json").read_text())
    feature_map = {
        str(item["id"]): sorted(str(value) for value in item.get("features", []))
        for item in inventory["files"]
    }
    new_ids = sorted(
        identifier
        for identifier, record in current.items()
        if record.get("evaluation_status") == "verified_normalized_identity"
        and baseline[identifier].get("evaluation_status")
        != "verified_normalized_identity"
    )
    feature_counts = Counter(
        feature for identifier in new_ids for feature in feature_map.get(identifier, [])
    )
    combinations = Counter(tuple(feature_map.get(identifier, [])) for identifier in new_ids)
    baseline_summary = json.loads((args.baseline / "external-summary.json").read_text())
    current_summary = json.loads((args.current / "external-summary.json").read_text())
    verified_records = [
        record
        for record in current.values()
        if record.get("evaluation_status") == "verified_normalized_identity"
    ]
    verified_rule_instances = sum(
        len(record.get("rules", [])) for record in verified_records
    )
    verified_unique_rules = {
        (str(record["repository"]), str(rule["identifier"]))
        for record in verified_records
        for rule in record.get("rules", [])
    }
    report = {
        "schema_version": 1,
        "target": "YARA 4.5.8",
        "baseline_verified_files": baseline_summary["verified_complete_files"],
        "current_verified_files": current_summary["verified_complete_files"],
        "newly_verified_files": len(new_ids),
        "rules_with_deterministic_recovery": current_summary["rules"][
            "recovered_instances"
        ],
        "rule_instances_inside_verified_complete_files": verified_rule_instances,
        "unique_rules_inside_verified_complete_files": len(verified_unique_rules),
        "preliminary_deterministic_delta": (
            current_summary["files"]["complete_deterministic_recovery"]
            - baseline_summary["files"]["complete_deterministic_recovery"]
        ),
        "exact_gate_rejections_after_preliminary_recovery": sum(
            record.get("evaluation_status") == "recovered_compile_failed"
            for record in current.values()
        ),
        "feature_involvement_non_additive": dict(sorted(feature_counts.items())),
        "feature_combinations": [
            {"features": list(features), "newly_verified_files": count}
            for features, count in combinations.most_common()
        ],
        "phase6_attribution": {
            "decoder_fix": feature_counts["decoder_failure"],
            "structured_bounded_or_nested_repetition": feature_counts[
                "bounded_or_nested_repetition"
            ],
            "branch_graph": feature_counts["branch_graph"],
            "backward_control_flow": feature_counts["backward_control_flow"],
            "xor_inverse": feature_counts["xor_transformation"],
            "base64_or_base64wide_inverse": 0,
            "masked_literal_canonicalization": feature_counts["masked_literal"],
        },
        "attribution_guard": (
            "Feature counts record involvement in newly verified files and overlap. "
            "They must not be summed. The frozen Phase 5 inventory did not separate "
            "bounded from nested repetition, so only the combined repeat family is reported."
        ),
        "files": [
            {
                "id": identifier,
                "repository": current[identifier]["repository"],
                "path": current[identifier]["path"],
                "baseline_features": feature_map.get(identifier, []),
            }
            for identifier in new_ids
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
