#!/usr/bin/env python3
"""Build the file-by-file Phase 8 base64 solver and acceptance inventory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from yaradec.pipeline import recover_bytes

ROOT = Path(__file__).resolve().parents[1]
EVALUATION = ROOT / "build" / "external" / "evaluation"
EXACT = ROOT / "build" / "external" / "phase8-exact-runtime"
OUTPUT = ROOT / "build" / "base64-inverse" / "phase8-base64-inventory.json"
SENSITIVE_KINDS = {"count", "count_in", "offset", "length", "found_at", "found_in"}


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _sensitive_identifiers(node: object) -> set[str]:
    if not isinstance(node, dict):
        return set()
    result: set[str] = set()
    kind = node.get("kind")
    args = node.get("args", [])
    if kind in SENSITIVE_KINDS and isinstance(args, list):
        for child in args:
            if isinstance(child, dict) and child.get("kind") == "string":
                value = child.get("value")
                if isinstance(value, str):
                    result.add(value)
    if isinstance(args, list):
        for child in args:
            result.update(_sensitive_identifiers(child))
    return result


def main() -> int:
    exact = {
        str(item["id"]): item
        for item in _read_jsonl(EXACT / "exact-observable-records.jsonl")
    }
    files = []
    for record in _read_jsonl(EVALUATION / "external-records.jsonl"):
        patterns = [
            (rule, pattern)
            for rule in record.get("rules", [])
            for pattern in rule.get("patterns", [])
            if pattern.get("ambiguity_ir") is not None
        ]
        if not patterns:
            continue
        identifier = str(record["id"])
        compiled = (
            EVALUATION
            / str(record["repository"])
            / "compiled"
            / f"{identifier}.yarc"
        )
        recovery = recover_bytes(compiled.read_bytes(), retain_pattern_evidence=False)
        sensitive_by_rule = {
            outcome.rule.identifier: (
                set()
                if outcome.condition is None
                else _sensitive_identifiers(outcome.condition.to_dict())
            )
            for outcome in recovery.outcomes
        }
        pattern_records = []
        for rule, pattern in patterns:
            ambiguity = pattern["ambiguity_ir"]
            reports = ambiguity.get("constraint_reports", [])
            hypotheses = [
                hypothesis
                for group in reports
                for hypothesis in group.get("hypotheses", [])
            ]
            canonical = ambiguity.get("canonical_plaintext_hex")
            accepted = (
                record.get("evaluation_status") == "verified_normalized_identity"
                and exact.get(identifier, {}).get("agreement_rate") == 1.0
            )
            pattern_records.append(
                {
                    "rule": rule["identifier"],
                    "string_identifier": pattern["identifier"],
                    "transformation": ambiguity["transformation"],
                    "compiled_string_flags": ambiguity["compiled_string_flags"],
                    "source_character_modes": ambiguity["source_character_modes"],
                    "verifier_fragment_count": len(ambiguity["verifier_fragments"]),
                    "alignment_group_count": len(reports),
                    "condition_occurrence_sensitive": pattern["identifier"]
                    in sensitive_by_rule.get(str(rule["identifier"]), set()),
                    "canonical_plaintext_hex": canonical,
                    "bounded_solver_status": ambiguity["inverse_solver_status"],
                    "bounded_solver_steps": sum(
                        int(hypothesis.get("solver_steps", 0)) for hypothesis in hypotheses
                    ),
                    "bounded_lengths_tested": sum(
                        int(hypothesis.get("lengths_tested", 0))
                        for hypothesis in hypotheses
                    ),
                    "search_exhausted": all(
                        bool(hypothesis.get("search_exhausted"))
                        for hypothesis in hypotheses
                        if hypothesis.get("status") == "SAT_UNVERIFIED"
                    ),
                    "acceptance_status": (
                        "VERIFIED_CANONICAL_EQUIVALENT"
                        if accepted and canonical is not None
                        else ambiguity["inverse_solver_status"]
                    ),
                    "exact_structural_identity": record.get("normalized_patterns_identical"),
                    "exact_runtime_agreement": exact.get(identifier, {}).get(
                        "agreement_rate"
                    ),
                    "source_verbatim_claim": False,
                }
            )
        files.append(
            {
                "id": identifier,
                "repository": record["repository"],
                "revision": record["revision"],
                "path": record["path"],
                "transformed_patterns": len(pattern_records),
                "patterns": pattern_records,
                "exact_compilation": record.get("exact_recompile"),
                "normalized_condition_identity": record.get(
                    "normalized_condition_instructions_identical"
                ),
                "normalized_pattern_identity": record.get("normalized_patterns_identical"),
                "exact_runtime_agreement": exact.get(identifier, {}).get("agreement_rate"),
                "accepted_complete_recovery": record.get("acceptance", {}).get(
                    "accepted_complete_recovery"
                ),
            }
        )
    patterns = [pattern for item in files for pattern in item["patterns"]]
    report = {
        "schema": "yaradec.phase8-base64-inventory/v1",
        "source_used_by_solver": False,
        "original_source_used_for_posthoc_labels": False,
        "historical_phase7_unresolved_files": 14,
        "historical_phase7_unrecovered_rule_instances": 19,
        "files_evaluated": len(files),
        "patterns_evaluated": len(patterns),
        "base64_patterns": sum(item["transformation"] == "base64" for item in patterns),
        "base64wide_patterns": sum(
            item["transformation"] == "base64wide" for item in patterns
        ),
        "occurrence_sensitive_patterns": sum(
            bool(item["condition_occurrence_sensitive"]) for item in patterns
        ),
        "verified_canonical_equivalents": sum(
            item["acceptance_status"] == "VERIFIED_CANONICAL_EQUIVALENT"
            for item in patterns
        ),
        "files_newly_accepted": sum(
            bool(item["accepted_complete_recovery"]) for item in files
        ),
        "source_verbatim_recoveries_claimed": 0,
        "formal_equivalence": False,
        "bounded_model": (
            "complete literal verifier paths, exact YARA 4.5.8 trimming equations, "
            "standard alphabet canonicalization, at most 512 source bytes"
        ),
        "acceptance_gates": [
            "exact YARA 4.5.8 compilation",
            "normalized condition instructions",
            "typed condition IR",
            "normalized pattern records and verifier evidence",
            "restricted graph checks where applicable",
            "exact YARA 4.5.8 native finite observables",
        ],
        "files": files,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key != "files"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
