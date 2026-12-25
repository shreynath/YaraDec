#!/usr/bin/env python3
"""Build a machine-readable audit showing that known bad candidates are rejected."""

from __future__ import annotations

import argparse
import base64
import csv
import json
import subprocess
from pathlib import Path
from typing import Any

from yaradec.evaluation.external import (
    _graph_equivalence,
    _normalized_ir,
    _normalized_patterns,
    _normalized_rules,
)
from yaradec.pipeline import recover_bytes

ROOT = Path(__file__).resolve().parents[1]
EXACT_SCANNER = ROOT / "scripts" / "exact_scan_4_5_8.sh"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    document = json.loads(args.manifest.read_text())
    compile_rows = _compile_rows(args.output / "compile-manifest.tsv")
    records = []
    for case in document["cases"]:
        identifier = str(case["id"])
        row = compile_rows[identifier]
        record: dict[str, Any] = {
            "id": identifier,
            "category": case.get("category", "unspecified"),
            "expected_relation": case.get("expected_relation", "semantic_change"),
            "exact_compiler": "YARA 4.5.8",
            "original_compile": row["original_status"],
            "mutated_compile": row["mutated_status"],
            "mutated_compile_error": _error(row["mutated_error_base64"]),
            "rejected_by": [],
            "accepted": False,
        }
        if row["original_status"] != "compiled":
            raise RuntimeError(f"audit original failed compilation: {identifier}")
        if row["mutated_status"] != "compiled":
            record["rejected_by"] = ["exact_compilation"]
            record["outcome"] = (
                "expected_compile_rejection"
                if record["expected_relation"] == "compile_invalid"
                else "compile_rejection"
            )
            record["expectation_met"] = record["expected_relation"] in {
                "compile_invalid",
                "semantic_change",
            }
            records.append(record)
            continue
        original_path = args.output / "compiled" / f"{identifier}.original.yarc"
        mutated_path = args.output / "compiled" / f"{identifier}.mutated.yarc"
        original = recover_bytes(
            original_path.read_bytes(), retain_pattern_evidence=False
        )
        mutated = recover_bytes(mutated_path.read_bytes(), retain_pattern_evidence=False)
        graph = _graph_equivalence(original, mutated)
        graph_counts = graph["counts"]
        if not isinstance(graph_counts, dict):
            raise TypeError("graph counts must be a mapping")
        gates = {
            "condition_instructions_identical": _normalized_rules(original)
            == _normalized_rules(mutated),
            "typed_ir_identical": _normalized_ir(original) == _normalized_ir(mutated),
            "pattern_records_identical": _normalized_patterns(original)
            == _normalized_patterns(mutated),
            "pattern_graph_counterexamples": int(graph_counts.get("counterexample", 0)),
        }
        observable_report = _exact_observables(
            original_path,
            mutated_path,
            [bytes.fromhex(value) for value in case["samples_hex"]],
            args.output / "samples" / identifier,
        )
        comparison = observable_report["comparison"]
        gates["observable_agreement"] = comparison["agreement_rate"]
        gates["observable_samples"] = comparison["samples"]
        gates["observable_warnings"] = comparison["warnings"]
        gates["observable_scan_errors"] = comparison["scan_errors"]
        rejected_by = [
            name
            for name, value in gates.items()
            if (name == "pattern_graph_counterexamples" and value != 0)
            or (name == "observable_agreement" and value != 1.0)
            or (name in {"observable_warnings", "observable_scan_errors"} and value != 0)
            or (
                name
                not in {
                    "pattern_graph_counterexamples",
                    "observable_agreement",
                    "observable_samples",
                    "observable_warnings",
                    "observable_scan_errors",
                }
                and not value
            )
        ]
        record["gates"] = gates
        record["rejected_by"] = rejected_by
        record["accepted"] = not rejected_by
        relation = record["expected_relation"]
        finite_runtime_agreement = gates["observable_agreement"] == 1.0
        if relation == "semantic_change":
            record["outcome"] = "change_detected" if rejected_by else "survived_all_gates"
            record["expectation_met"] = bool(rejected_by)
        elif relation == "semantic_preserving":
            record["outcome"] = (
                "finite_semantic_preservation_supported"
                if finite_runtime_agreement
                else "behavioral_counterexample"
            )
            record["expectation_met"] = finite_runtime_agreement
        else:
            record["outcome"] = (
                "finite_runtime_agreement_with_structural_change"
                if finite_runtime_agreement and rejected_by
                else "behavioral_difference"
                if not finite_runtime_agreement
                else "survived_all_gates"
            )
            record["expectation_met"] = True
        records.append(record)
    report = {
        "schema_version": 2,
        "target": document["target"],
        "observable_runtime": {
            "engine": "native libyara",
            "version": "4.5.8",
            "commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
        },
        "cases": len(records),
        "rejected": sum(not item["accepted"] for item in records),
        "survived_all_gates": sum(item["accepted"] for item in records),
        "expectations_met": sum(bool(item["expectation_met"]) for item in records),
        "expectation_failures": sum(not bool(item["expectation_met"]) for item in records),
        "records": records,
        "formal_equivalence": False,
        "interpretation": (
            "A surviving semantic-preserving mutation is expected, and any other survivor is "
            "a counterexample candidate rather than automatic proof of a decompiler defect."
        ),
    }
    output = args.output / "mutation-audit.json"
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["expectation_failures"] == 0 else 1


def _exact_observables(
    original_path: Path,
    mutated_path: Path,
    samples: list[bytes],
    sample_directory: Path,
) -> dict[str, Any]:
    sample_directory.mkdir(parents=True, exist_ok=True)
    sample_paths = []
    for index, sample in enumerate(samples):
        path = sample_directory / f"{index:04d}.bin"
        path.write_bytes(sample)
        sample_paths.append(path)
    completed = subprocess.run(
        [
            str(EXACT_SCANNER),
            "--rules",
            str(original_path),
            "--candidate",
            str(mutated_path),
            *(str(path) for path in sample_paths),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    result = json.loads(completed.stdout)
    if result.get("engine", {}).get("version") != "4.5.8":
        raise RuntimeError("mutation audit did not use exact YARA 4.5.8")
    return result


def _compile_rows(path: Path) -> dict[str, dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as stream:
        return {
            str(row["id"]): {str(key): str(value) for key, value in row.items()}
            for row in csv.DictReader(stream, delimiter="\t")
        }


def _error(value: str) -> str | None:
    if not value:
        return None
    return base64.b64decode(value).decode("utf-8", errors="replace").strip() or None


if __name__ == "__main__":
    raise SystemExit(main())
