"""Aggregate exact-compiled, topology-grouped pattern recovery results."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from yaradec.pipeline import recover_bytes


def evaluate_pattern_dataset(root: Path) -> dict[str, object]:
    records = [
        json.loads(line) for line in (root / "dataset.jsonl").read_text().splitlines() if line
    ]
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    total_graphs = 0
    total_pattern_ir = 0
    for record in records:
        identifier = str(record["identifier"])
        recovery = recover_bytes((root / "compiled" / f"{identifier}.yarc").read_bytes())
        pattern_strings = [
            string
            for outcome in recovery.outcomes
            for string in outcome.rule.strings
            if string.pattern_instructions or string.pattern_graphs
        ]
        graphs = sum(len(string.pattern_graphs) for string in pattern_strings)
        pattern_ir = sum(string.pattern_ir is not None for string in pattern_strings)
        total_graphs += graphs
        total_pattern_ir += pattern_ir
        validation = record.get("validation")
        grouped[str(record["structure"])].append(
            {
                "complete": record.get("recovery_status") == "complete",
                "graphs": graphs,
                "pattern_ir": pattern_ir,
                "samples": _integer(validation, "samples"),
                "agreed": _integer(validation, "agreed"),
                "runtime_ns": int(record.get("runtime_ns", 0)),
                "split": record["split"],
                "expected_recovery": record["expected_recovery"],
            }
        )
    by_structure: dict[str, object] = {}
    for structure, items in sorted(grouped.items()):
        samples = sum(item["samples"] for item in items)
        agreed = sum(item["agreed"] for item in items)
        by_structure[structure] = {
            "examples": len(items),
            "split": items[0]["split"],
            "benchmark_class": items[0]["expected_recovery"],
            "complete_recoveries": sum(item["complete"] for item in items),
            "pattern_graphs": sum(item["graphs"] for item in items),
            "pattern_ir_nodes_roots": sum(item["pattern_ir"] for item in items),
            "behavioral_samples": samples,
            "behavioral_agreements": agreed,
            "behavioral_agreement_rate": agreed / samples if samples else None,
            "mean_runtime_ns": sum(item["runtime_ns"] for item in items) / len(items),
        }
    complete = sum(record.get("recovery_status") == "complete" for record in records)
    quality = json.loads((root / "quality-report.json").read_text())
    report: dict[str, object] = {
        "schema_version": 1,
        "target": "YARA 4.5.8",
        "compiler_commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
        "seed": records[0]["seed"] if records else None,
        "examples": len(records),
        "complete_recoveries": complete,
        "unresolved": len(records) - complete,
        "complete_recovery_rate": complete / len(records) if records else 0.0,
        "pattern_graphs": total_graphs,
        "pattern_ir_roots": total_pattern_ir,
        "structure_leaks": quality["structure_leaks"],
        "exact_duplicate_binaries": quality["exact_duplicate_binaries"],
        "source_exposed_to_recovery": False,
        "ground_truth_use": "evaluation and dataset preparation only",
        "by_structure": by_structure,
        "formal_equivalence": False,
        "training_performed": False,
    }
    (root / "pattern-benchmark-report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def _integer(value: object, key: str) -> int:
    if not isinstance(value, dict):
        return 0
    result = value.get(key, 0)
    return result if isinstance(result, int) else 0
