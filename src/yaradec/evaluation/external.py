"""Evaluate exact-version compiled rules without using source as a recovery hint."""

from __future__ import annotations

import base64
import csv
import json
import re
import resource
import subprocess
import sys
import time
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from yaradec.analysis.coverage import opcode_inventory
from yaradec.binary.format import (
    CODE,
    STRING_FLAGS_BASE64,
    STRING_FLAGS_BASE64_WIDE,
    STRING_FLAGS_CHAIN_PART,
    STRING_FLAGS_CHAIN_TAIL,
    STRING_FLAGS_HEXADECIMAL,
    STRING_FLAGS_REGEXP,
    STRING_FLAGS_XOR,
)
from yaradec.binary.parser import parse_compiled_file
from yaradec.errors import YaraDecError
from yaradec.pipeline import recover_bytes
from yaradec.verification.compare import (
    compare_compiled,
    compare_compiled_observables,
    corpus_for,
)

_RULE = re.compile(r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+[A-Za-z_][A-Za-z0-9_]*")
_CONSTRUCTS: dict[str, re.Pattern[str]] = {
    "regular_expression": re.compile(r"=\s*/"),
    "hex_pattern": re.compile(r"=\s*\{"),
    "xor_modifier": re.compile(r"\bxor(?:\s*\(|\b)"),
    "base64_modifier": re.compile(r"\bbase64(?:wide)?\b"),
    "module_import": re.compile(r"(?m)^\s*import\s+\""),
    "module_call": re.compile(r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\s*\("),
    "object_iteration": re.compile(r"\bfor\s+\w+(?:\s*,\s*\w+)?\s+in\s+\w+\."),
    "value_iteration": re.compile(r"\bfor\s+\w+\s+\w+\s+in\s*\("),
    "string_set_iteration": re.compile(r"\bfor\s+\w+\s+of\s*\("),
    "string_count": re.compile(r"#[A-Za-z_]"),
    "string_offset": re.compile(r"@[A-Za-z_]"),
    "string_length": re.compile(r"![A-Za-z_]"),
    "quantified_set": re.compile(r"\b(?:all|any|none|\d+)\s+of\b"),
    "matches_operator": re.compile(r"\bmatches\b"),
    "array_lookup": re.compile(r"\w+\s*\[.+?\]"),
    "defined_operator": re.compile(r"\bdefined\b"),
}


def fetch_external_sources(config_path: Path, destination: Path) -> list[dict[str, str]]:
    config = json.loads(config_path.read_text())
    destination.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, str]] = []
    for source in config["sources"]:
        name = str(source["name"])
        url = str(source["url"])
        revision = str(source["revision"])
        target = destination / name
        if not (target / ".git").is_dir():
            subprocess.run(
                ["git", "clone", "--filter=blob:none", "--no-checkout", url, str(target)],
                check=True,
            )
        subprocess.run(
            ["git", "-C", str(target), "fetch", "--depth", "1", "origin", revision],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(target), "checkout", "--detach", revision],
            check=True,
        )
        actual = subprocess.run(
            ["git", "-C", str(target), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if actual != revision:
            raise RuntimeError(f"{name} resolved to {actual}, expected {revision}")
        results.append({"name": name, "revision": actual, "path": str(target)})
    return results


def analyze_external_corpus(root: Path, sources_root: Path) -> dict[str, object]:
    """Analyze compiled artifacts; original source is used only for post-hoc labels."""
    started = time.perf_counter()
    recovered_root = root / "recovered"
    recovered_root.mkdir(parents=True, exist_ok=True)
    for stale in recovered_root.glob("*.yar"):
        stale.unlink()
    records: list[dict[str, Any]] = []
    construct_counts: Counter[str] = Counter()
    observed_opcodes: Counter[str] = Counter()
    compilation: Counter[str] = Counter()
    total_source_rules = 0
    for manifest in sorted(root.glob("*/compile-manifest.tsv")):
        repository_root = manifest.parent
        for compiled_record in _read_tsv(manifest):
            compilation[str(compiled_record["status"])] += 1
            repository = str(compiled_record["repository"])
            relative = str(compiled_record["path"])
            source_path = sources_root / repository / relative
            source_text = source_path.read_text(encoding="utf-8", errors="replace")
            constructs = sorted(_source_constructs(source_text))
            construct_counts.update(constructs)
            source_rule_count = len(_RULE.findall(source_text))
            total_source_rules += source_rule_count
            record: dict[str, Any] = {
                **compiled_record,
                "source_rule_count": source_rule_count,
                "source_constructs_posthoc": constructs,
                "source_used_by_recovery": False,
                "compiler_version": "4.5.8",
                "compiler_error": _decode_error(str(compiled_record["error_base64"])),
                "rules": [],
                "acceptance": {
                    "ir_recovered": False,
                    "source_generated": False,
                    "exact_compilation": None,
                    "compiled_structures_validated": None,
                    "behavioral_tests_passed": None,
                    "observable_tests_passed": None,
                    "accepted_complete_recovery": False,
                },
            }
            if compiled_record["status"] != "compiled":
                record["evaluation_status"] = "compiler_incompatible"
                record["failure_category"] = "compile_incompatible"
                records.append(record)
                continue
            identifier = str(compiled_record["id"])
            compiled_path = repository_root / "compiled" / f"{identifier}.yarc"
            try:
                recovery = recover_bytes(compiled_path.read_bytes())
            except YaraDecError as exc:
                record["evaluation_status"] = "pipeline_failure"
                record["failure_category"] = "E_parser_or_disassembler"
                record["pipeline_error"] = str(exc)
                records.append(record)
                continue
            observed_opcodes.update(item.name for item in recovery.instructions)
            rule_records = []
            for outcome in recovery.outcomes:
                category = None if outcome.supported else _failure_category(outcome.reason or "")
                patterns = [
                    {
                        "identifier": item.identifier,
                        "family": _pattern_family(item.flags),
                        "recovered": item.supported,
                        "canonical_source": item.source_pattern,
                        "reason": item.unsupported_reason,
                        "internal_fragment": item.internal_fragment,
                        "instructions": [
                            str(instruction["name"])
                            for instruction in item.pattern_instructions
                        ],
                        "ambiguity_ir": item.base64_ir,
                    }
                    for item in outcome.rule.strings
                    if _pattern_family(item.flags) is not None
                ]
                rule_records.append(
                    {
                        "identifier": outcome.rule.identifier,
                        "recovered": outcome.supported,
                        "reason": outcome.reason,
                        "failure_category": category,
                        "string_kinds": sorted(
                            {
                                item.unsupported_reason
                                for item in outcome.rule.strings
                                if not item.supported and item.unsupported_reason
                            }
                        ),
                        "patterns": patterns,
                    }
                )
            record["rules"] = rule_records
            record["rule_count"] = len(rule_records)
            record["rules_recovered"] = sum(item["recovered"] for item in rule_records)
            record["opcodes"] = dict(
                sorted(Counter(item.name for item in recovery.instructions).items())
            )
            if recovery.empty_artifact is not None:
                record["artifact_kind"] = "empty_compiled_artifact"
                record["empty_compiled_artifact"] = {
                    "num_rules": recovery.empty_artifact.num_rules,
                    "num_strings": recovery.empty_artifact.num_strings,
                    "num_namespaces": recovery.empty_artifact.num_namespaces,
                    "namespaces": list(recovery.empty_artifact.namespaces),
                    "imports": list(recovery.empty_artifact.imports),
                    "externals": [
                        {"identifier": identifier, "type": type_name}
                        for identifier, type_name in recovery.empty_artifact.externals
                    ],
                    "opcodes": list(recovery.empty_artifact.opcodes),
                    "counts_as_recovered_file": False,
                    "reason": (
                        "valid YARA 4.5.8 arena with no compiled rule records; "
                        "commonly produced by comment-only or include-index source"
                    ),
                }
                record["evaluation_status"] = "empty_compiled_artifact"
                record["failure_category"] = None
            elif recovery.complete:
                recovered_source = recovery.source()
                (recovered_root / f"{identifier}.yar").write_text(recovered_source)
                record["evaluation_status"] = "recovered_pending_exact_recompile"
                record["failure_category"] = None
                record["acceptance"]["ir_recovered"] = True
                record["acceptance"]["source_generated"] = True
            else:
                record["evaluation_status"] = "unresolved"
                categories = [
                    str(item["failure_category"])
                    for item in rule_records
                    if item["failure_category"] is not None
                ]
                record["failure_category"] = (
                    Counter(categories).most_common(1)[0][0]
                    if categories
                    else "D_unsupported_or_unrepresentable"
                )
            records.append(record)
    _write_jsonl(root / "external-records.jsonl", records)
    unresolved = _select_unresolved(records, limit=100)
    _write_jsonl(root / "unresolved-cases.jsonl", unresolved)
    summary = _summary(
        records,
        compilation=compilation,
        construct_counts=construct_counts,
        observed_opcodes=observed_opcodes,
        total_source_rules=total_source_rules,
        unresolved=unresolved,
    )
    summary["analysis_runtime_seconds"] = time.perf_counter() - started
    summary["analysis_peak_rss_bytes"] = _peak_rss_bytes()
    (root / "external-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def finalize_external_corpus(root: Path) -> dict[str, object]:
    started = time.perf_counter()
    records_path = root / "external-records.jsonl"
    pending_records_path = root / "external-records.finalizing.jsonl"
    graph_audit_path = root / "external-graph-equivalence-records.jsonl"
    manifest_path = root / "recovered-compile-manifest.tsv"
    exact = {str(item["id"]): item for item in _read_tsv(manifest_path)}
    exact_compiled = 0
    raw_code_identical = 0
    normalized_identical = 0
    ir_identical = 0
    pattern_identical = 0
    verified_files = 0
    graph_equivalence_counts: Counter[str] = Counter()
    with (
        records_path.open(encoding="utf-8") as source,
        pending_records_path.open("w", encoding="utf-8") as destination,
        graph_audit_path.open("w", encoding="utf-8") as graph_audit,
    ):
        for line in source:
            if not line.strip():
                continue
            record = json.loads(line)
            identifier = str(record["id"])
            acceptance = record.setdefault(
                "acceptance",
                {
                    "ir_recovered": record.get("evaluation_status")
                    in {
                        "recovered_pending_exact_recompile",
                        "verified_normalized_identity",
                        "normalized_identity_mismatch",
                        "recovered_compile_failed",
                    },
                    "source_generated": record.get("evaluation_status")
                    in {
                        "recovered_pending_exact_recompile",
                        "verified_normalized_identity",
                        "normalized_identity_mismatch",
                        "recovered_compile_failed",
                    },
                    "exact_compilation": None,
                    "compiled_structures_validated": None,
                    "behavioral_tests_passed": None,
                    "observable_tests_passed": None,
                    "accepted_complete_recovery": False,
                },
            )
            if not isinstance(acceptance, dict):
                raise TypeError("acceptance state must be a mapping")
            try:
                if record.get("evaluation_status") not in {
                    "recovered_pending_exact_recompile",
                    "verified_normalized_identity",
                    "normalized_identity_mismatch",
                }:
                    record["exact_recompile"] = None
                    record["condition_code_identical"] = None
                    continue
                result = exact.get(identifier)
                if result is None:
                    record["exact_recompile"] = None
                    record["condition_code_identical"] = None
                    continue
                compiled = result["status"] == "compiled"
                record["exact_recompile"] = compiled
                acceptance["exact_compilation"] = compiled
                record["exact_recompile_error"] = _decode_error(
                    str(result["error_base64"])
                )
                if not compiled:
                    record["condition_code_identical"] = False
                    record["evaluation_status"] = "recovered_compile_failed"
                    continue
                exact_compiled += 1
                repository_root = root / str(record["repository"])
                original = repository_root / "compiled" / f"{identifier}.yarc"
                candidate = root / "recovered-compiled" / f"{identifier}.yarc"
                original_data = original.read_bytes()
                candidate_data = candidate.read_bytes()
                raw_same = (
                    parse_compiled_file(original_data).section(CODE).data
                    == parse_compiled_file(candidate_data).section(CODE).data
                )
                original_recovery = recover_bytes(
                    original_data, retain_pattern_evidence=False
                )
                original_rules = _normalized_rules(original_recovery)
                original_ir = _normalized_ir(original_recovery)
                original_patterns = _normalized_patterns(original_recovery)
                original_graph_ir = _pattern_ir_records(original_recovery)
                del original_recovery, original_data
                candidate_recovery = recover_bytes(
                    candidate_data, retain_pattern_evidence=False
                )
                normalized_same = original_rules == _normalized_rules(candidate_recovery)
                recovered_ir_same = original_ir == _normalized_ir(candidate_recovery)
                recovered_patterns_same = original_patterns == _normalized_patterns(
                    candidate_recovery
                )
                graph_equivalence = _graph_equivalence_records(
                    original_graph_ir, _pattern_ir_records(candidate_recovery)
                )
                record["raw_code_section_identical"] = raw_same
                record["normalized_condition_instructions_identical"] = normalized_same
                record["recovered_ir_identical"] = recovered_ir_same
                record["normalized_patterns_identical"] = recovered_patterns_same
                graph_counts = graph_equivalence["counts"]
                if not isinstance(graph_counts, dict):
                    raise TypeError("pattern graph equivalence counts must be a mapping")
                typed_graph_counts = {
                    str(key): int(value) for key, value in graph_counts.items()
                }
                graph_equivalence_counts.update(typed_graph_counts)
                graph_results = graph_equivalence.get("results", [])
                if graph_results:
                    graph_audit.write(
                        json.dumps(
                            {"id": identifier, "results": graph_results},
                            sort_keys=True,
                        )
                        + "\n"
                    )
                record["pattern_graph_equivalence"] = {
                    "counts": typed_graph_counts,
                    "details_artifact": graph_audit_path.name,
                }
                verified = (
                    normalized_same
                    and recovered_ir_same
                    and recovered_patterns_same
                    and typed_graph_counts.get("counterexample", 0) == 0
                )
                record["condition_code_identical"] = verified
                record["evaluation_status"] = (
                    "verified_normalized_identity"
                    if verified
                    else "normalized_identity_mismatch"
                )
                acceptance["compiled_structures_validated"] = verified
                acceptance["accepted_complete_recovery"] = verified
                raw_code_identical += int(raw_same)
                normalized_identical += int(normalized_same)
                ir_identical += int(recovered_ir_same)
                pattern_identical += int(recovered_patterns_same)
            finally:
                verified_files += int(
                    record.get("evaluation_status") == "verified_normalized_identity"
                )
                destination.write(json.dumps(record, sort_keys=True) + "\n")
    pending_records_path.replace(records_path)
    summary = json.loads((root / "external-summary.json").read_text())
    summary["exact_recovered_compilation"] = {
        "attempted": len(exact),
        "compiled": exact_compiled,
        "raw_code_section_identical": raw_code_identical,
        "normalized_condition_instructions_identical": normalized_identical,
        "recovered_ir_identical": ir_identical,
        "normalized_patterns_identical": pattern_identical,
        "pattern_graph_equivalence": dict(sorted(graph_equivalence_counts.items())),
        "pattern_graph_equivalence_model": (
            "Exact relocated-offset-independent Pattern IR identity, otherwise "
            "assertion-free byte-language product equivalence; modifiers, offsets, "
            "lengths, greedy priority, and chained observations require other gates."
        ),
        "verified_normalized_identity": verified_files,
        "compiler_version": "4.5.8",
        "normalization_note": (
            "OP_IMPORT placement and relocated reference offsets are excluded from per-rule "
            "instruction comparison; recovered typed IR and canonical pattern records "
            "must also be identical."
        ),
        "runtime_seconds": time.perf_counter() - started,
        "peak_rss_bytes": _peak_rss_bytes(),
    }
    summary["verified_complete_files"] = verified_files
    compatible = int(summary["files"]["compiler_compatible"])
    summary["verified_complete_file_rate"] = (
        verified_files / compatible if compatible else 0.0
    )
    (root / "external-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def validate_external_behavior(
    root: Path,
    *,
    max_samples_per_file: int = 32,
) -> dict[str, object]:
    started = time.perf_counter()
    records = _read_jsonl(root / "external-records.jsonl")
    results: list[dict[str, object]] = []
    for record in records:
        if record.get("evaluation_status") != "verified_normalized_identity":
            continue
        identifier = str(record["id"])
        original_path = (
            root
            / str(record["repository"])
            / "compiled"
            / f"{identifier}.yarc"
        )
        recovered_path = root / "recovered" / f"{identifier}.yar"
        recovery = recover_bytes(original_path.read_bytes())
        samples: list[bytes] = []
        for outcome in recovery.outcomes:
            samples.extend(corpus_for(outcome.rule.strings, outcome.condition))
        samples = _unique_bytes(samples)[:max_samples_per_file]
        agreement = compare_compiled(original_path, recovered_path.read_text(), samples)
        acceptance = record.get("acceptance")
        if isinstance(acceptance, dict):
            acceptance["behavioral_tests_passed"] = (
                agreement.compile_error is None and agreement.rate == 1.0
            )
        results.append(
            {
                "id": identifier,
                "repository": record["repository"],
                "path": record["path"],
                "samples": agreement.samples,
                "agreed": agreement.agreed,
                "agreement_rate": agreement.rate,
                "compile_error": agreement.compile_error,
                "disagreements": len(agreement.disagreements),
                "accepted_structural_baseline": True,
                "behavioral_validation_passed": (
                    agreement.compile_error is None and agreement.rate == 1.0
                ),
            }
        )
    output = root / "external-behavior-records.jsonl"
    _write_jsonl(output, results)
    _write_jsonl(root / "external-records.jsonl", records)
    total_samples = sum(
        item["samples"] if isinstance(item["samples"], int) else 0 for item in results
    )
    total_agreed = sum(
        item["agreed"] if isinstance(item["agreed"], int) else 0 for item in results
    )
    fully_agreed = sum(
        item["compile_error"] is None and item["agreement_rate"] == 1.0 for item in results
    )
    report = {
        "files": len(results),
        "files_with_full_agreement": fully_agreed,
        "samples": total_samples,
        "agreed": total_agreed,
        "agreement_rate": total_agreed / total_samples if total_samples else 0.0,
        "sample_cap_per_file": max_samples_per_file,
        "sample_generation": "pattern- and predicate-directed benign boundary corpus",
        "formal_equivalence": False,
        "runtime_seconds": time.perf_counter() - started,
        "peak_rss_bytes": _peak_rss_bytes(),
        "records": str(output),
    }
    (root / "external-behavior-summary.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def validate_external_observables(
    root: Path,
    *,
    max_samples_per_file: int = 32,
) -> dict[str, object]:
    """Compare rule and per-string match observables on the directed corpus."""
    started = time.perf_counter()
    records = _read_jsonl(root / "external-records.jsonl")
    results: list[dict[str, object]] = []
    for record in records:
        if record.get("evaluation_status") != "verified_normalized_identity":
            continue
        identifier = str(record["id"])
        original_path = (
            root / str(record["repository"]) / "compiled" / f"{identifier}.yarc"
        )
        recovered_path = root / "recovered" / f"{identifier}.yar"
        recovery = recover_bytes(original_path.read_bytes())
        samples: list[bytes] = []
        for outcome in recovery.outcomes:
            samples.extend(corpus_for(outcome.rule.strings, outcome.condition))
        samples = _unique_bytes(samples)[:max_samples_per_file]
        agreement = compare_compiled_observables(
            original_path,
            recovered_path.read_text(),
            samples,
        )
        acceptance = record.get("acceptance")
        if isinstance(acceptance, dict):
            acceptance["observable_tests_passed"] = (
                agreement.compile_error is None and agreement.rate == 1.0
            )
        results.append(
            {
                "id": identifier,
                "repository": record["repository"],
                "path": record["path"],
                "samples": agreement.samples,
                "agreed": agreement.agreed,
                "agreement_rate": agreement.rate,
                "compile_error": agreement.compile_error,
                "disagreements": [
                    {
                        "sample_index": item.sample_index,
                        "sample_length": item.sample_length,
                        "original": item.original,
                        "recovered": item.recovered,
                    }
                    for item in agreement.disagreements
                ],
                "accepted_structural_baseline": True,
                "observable_validation_passed": (
                    agreement.compile_error is None and agreement.rate == 1.0
                ),
            }
        )
    output = root / "external-observable-records.jsonl"
    _write_jsonl(output, results)
    _write_jsonl(root / "external-records.jsonl", records)
    total_samples = sum(
        item["samples"] if isinstance(item["samples"], int) else 0 for item in results
    )
    total_agreed = sum(
        item["agreed"] if isinstance(item["agreed"], int) else 0 for item in results
    )
    fully_agreed = sum(
        item["compile_error"] is None and item["agreement_rate"] == 1.0
        for item in results
    )
    disagreement_count = sum(
        len(item["disagreements"])
        for item in results
        if isinstance(item["disagreements"], list)
    )
    report = {
        "files": len(results),
        "files_with_full_agreement": fully_agreed,
        "samples": total_samples,
        "agreed": total_agreed,
        "agreement_rate": total_agreed / total_samples if total_samples else 0.0,
        "disagreements": disagreement_count,
        "sample_cap_per_file": max_samples_per_file,
        "observables": [
            "rule_decision",
            "string_identifier",
            "occurrence_count",
            "offset",
            "matched_length",
            "matched_data",
        ],
        "sample_generation": "pattern- and predicate-directed benign boundary corpus",
        "formal_equivalence": False,
        "runtime_seconds": time.perf_counter() - started,
        "peak_rss_bytes": _peak_rss_bytes(),
        "records": str(output),
    }
    (root / "external-observable-summary.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    return report


def _summary(
    records: list[dict[str, Any]],
    *,
    compilation: Counter[str],
    construct_counts: Counter[str],
    observed_opcodes: Counter[str],
    total_source_rules: int,
    unresolved: list[dict[str, Any]],
) -> dict[str, object]:
    compatible = [item for item in records if item["status"] == "compiled"]
    pipeline = [item for item in compatible if "rule_count" in item]
    rules = [rule for item in pipeline for rule in item["rules"]]
    recovered_rules = sum(rule["recovered"] for rule in rules)
    unique_rules: dict[tuple[str, str], dict[str, Any]] = {}
    for item in pipeline:
        for rule in item["rules"]:
            unique_rules.setdefault(
                (str(item["repository"]), str(rule["identifier"])),
                rule,
            )
    unique_recovered = sum(rule["recovered"] for rule in unique_rules.values())
    complete_files = sum(item["evaluation_status"].startswith("recovered") for item in pipeline)
    empty_artifacts = sum(
        item.get("evaluation_status") == "empty_compiled_artifact" for item in pipeline
    )
    failure_categories = Counter(
        str(rule["failure_category"])
        for rule in rules
        if rule["failure_category"] is not None
    )
    patterns = [
        pattern
        for rule in rules
        for pattern in rule.get("patterns", [])
        if isinstance(pattern, dict)
    ]
    pattern_families: dict[str, dict[str, int | float]] = {}
    for family in sorted({str(item["family"]) for item in patterns}):
        family_items = [item for item in patterns if item["family"] == family]
        recovered = sum(bool(item["recovered"]) for item in family_items)
        pattern_families[family] = {
            "observed_instances": len(family_items),
            "recovered_instances": recovered,
            "recovery_rate": recovered / len(family_items) if family_items else 0.0,
        }
    pattern_opcodes = Counter(
        str(opcode)
        for item in patterns
        for opcode in item.get("instructions", [])
    )
    support = opcode_inventory()
    symbolic = {
        str(item["name"])
        for item in support
        if item["status"] in {"reconstructed", "pattern_reconstructed", "control"}
    }
    independently_tested = {
        str(item["name"])
        for item in support
        if item["tests"] and item["status"] in {"reconstructed", "pattern_reconstructed"}
    }
    from yaradec.patterns.decoder import pattern_opcode_inventory

    return {
        "schema_version": 1,
        "target": "YARA 4.5.8",
        "source_used_by_recovery": False,
        "formal_equivalence": False,
        "files": {
            "collected": len(records),
            "compiler_compatible": compilation["compiled"],
            "compiler_incompatible": compilation["compile_failed"],
            "pipeline_evaluated": len(pipeline),
            "empty_compiled_artifacts": empty_artifacts,
            "complete_deterministic_recovery": complete_files,
            "complete_recovery_rate_over_compatible": complete_files / len(compatible)
            if compatible
            else 0.0,
        },
        "rules": {
            "source_estimate_collected": total_source_rules,
            "compiled_instances_including_includes": len(rules),
            "recovered_instances": recovered_rules,
            "instance_recovery_rate": recovered_rules / len(rules) if rules else 0.0,
            "unique_repository_identifier_pairs": len(unique_rules),
            "unique_identifiers_recovered": unique_recovered,
            "unique_identifier_recovery_rate": unique_recovered / len(unique_rules)
            if unique_rules
            else 0.0,
            "duplicate_compiled_instances": len(rules) - len(unique_rules),
            "deduplication_note": (
                "Files with includes compile referenced rules again; unique identifier metrics "
                "remove those repeated instances but may merge same-named revisions."
            ),
        },
        "opcode_metrics": {
            "decoder_implemented": sum(bool(item["decoder"]) for item in support),
            "symbolically_supported_or_control": len(symbolic),
            "with_declared_test_reference": len(independently_tested),
            "test_reference_warning": (
                "A referenced test file is not proof that every opcode was executed; use the "
                "coverage matrix regression_execution_count."
            ),
            "observed_external": len(observed_opcodes),
            "observed_counts": dict(sorted(observed_opcodes.items())),
        },
        "pattern_metrics": {
            "families": pattern_families,
            "instruction_inventory": pattern_opcode_inventory(),
            "decoded_instruction_counts": dict(sorted(pattern_opcodes.items())),
            "compiled_instances_include_repeated_includes": True,
            "recovery_definition": (
                "A source pattern was reconstructed from compiled data; file-level verification "
                "additionally requires exact recompilation and normalized pattern identity."
            ),
        },
        "construct_files_posthoc": dict(sorted(construct_counts.items())),
        "failure_categories": dict(sorted(failure_categories.items())),
        "unresolved_benchmark": {
            "cases": len(unresolved),
            "categories": dict(
                sorted(Counter(str(item["unresolved_class"]) for item in unresolved).items())
            ),
        },
        "artifacts": {
            "records": str(Path("external-records.jsonl")),
            "unresolved_cases": str(Path("unresolved-cases.jsonl")),
        },
    }


def _source_constructs(source: str) -> set[str]:
    constructs = {name for name, pattern in _CONSTRUCTS.items() if pattern.search(source)}
    if source.count("for ") >= 2:
        constructs.add("multiple_or_nested_iterations")
    return constructs


def _pattern_family(flags: int) -> str | None:
    if flags & (STRING_FLAGS_CHAIN_PART | STRING_FLAGS_CHAIN_TAIL):
        return "chain_fragment"
    if flags & STRING_FLAGS_BASE64_WIDE:
        return "base64wide"
    if flags & STRING_FLAGS_BASE64:
        return "base64"
    if flags & STRING_FLAGS_XOR:
        return "xor"
    if flags & STRING_FLAGS_REGEXP:
        return "regex"
    if flags & STRING_FLAGS_HEXADECIMAL:
        return "hex"
    return None


def _normalized_rules(recovery: Any) -> list[list[tuple[object, ...]]]:
    rules: list[list[tuple[object, ...]]] = []
    current: list[tuple[object, ...]] | None = None
    for item in recovery.instructions:
        if item.name == "OP_INIT_RULE":
            current = []
            continue
        if item.name == "OP_MATCH_RULE":
            if current is not None:
                rules.append(current)
            current = None
            continue
        if current is None:
            continue
        operand: object = "reference" if item.reference is not None else item.immediate
        current.append((item.name, operand, item.rule_index))
    return rules


def _normalized_ir(recovery: Any) -> list[dict[str, object] | None]:
    return [
        None if item.condition is None else _without_origins(item.condition.to_dict())
        for item in recovery.outcomes
    ]


def _normalized_patterns(recovery: Any) -> list[list[tuple[object, ...]]]:
    """Compare semantic string records after canonical recompilation.

    Condition bytecode identity alone does not prove that the strings referenced by
    that bytecode are unchanged. Internal bookkeeping flags are intentionally omitted;
    pattern kind/source, literal bytes, identifiers, and source-visible modifiers are
    retained.
    """
    return [
        [
            (
                string.identifier,
                string.source_pattern,
                string.payload.hex() if string.source_pattern is None else None,
                tuple(string.modifiers),
                _without_pattern_provenance(string.base64_ir),
                string.internal_fragment,
                string.chain_gap_min,
                string.chain_gap_max,
            )
            for string in outcome.rule.strings
        ]
        for outcome in recovery.outcomes
    ]


def _without_pattern_provenance(value: object) -> Any:
    if isinstance(value, dict):
        return {
            key: _without_pattern_provenance(item)
            for key, item in value.items()
            if key
            not in {
                "pool_index",
                "forward_offset",
                "backward_offset",
                "offset",
                "elapsed_ms",
            }
        }
    if isinstance(value, (list, tuple)):
        return [_without_pattern_provenance(item) for item in value]
    return value


def _graph_equivalence(left: Any, right: Any) -> dict[str, object]:
    return _graph_equivalence_records(
        _pattern_ir_records(left), _pattern_ir_records(right)
    )


def _pattern_ir_records(
    recovery: Any,
) -> list[tuple[str, list[tuple[str, dict[str, object] | None]]]]:
    return [
        (
            outcome.rule.identifier,
            [
                (string.identifier, string.pattern_ir)
                for string in outcome.rule.strings
            ],
        )
        for outcome in recovery.outcomes
    ]


def _graph_equivalence_records(
    left: list[tuple[str, list[tuple[str, dict[str, object] | None]]]],
    right: list[tuple[str, list[tuple[str, dict[str, object] | None]]]],
) -> dict[str, object]:
    from yaradec.patterns.equivalence import compare_pattern_ir, pattern_expr_from_dict

    counts: Counter[str] = Counter()
    results: list[dict[str, object]] = []
    if len(left) != len(right):
        return {
            "counts": {"not_comparable": 1},
            "results": [{"reason": "rule count differs"}],
        }
    for (left_rule, left_strings), (_, right_strings) in zip(left, right):
        if len(left_strings) != len(right_strings):
            counts["not_comparable"] += 1
            results.append(
                {
                    "rule": left_rule,
                    "reason": "string count differs",
                }
            )
            continue
        for (left_identifier, left_ir), (_, right_ir) in zip(
            left_strings, right_strings
        ):
            if left_ir is None or right_ir is None:
                counts["not_applicable"] += 1
                continue
            result = compare_pattern_ir(
                pattern_expr_from_dict(left_ir),
                pattern_expr_from_dict(right_ir),
            )
            counts[result.status] += 1
            results.append(
                {
                    "rule": left_rule,
                    "string": left_identifier,
                    **result.to_dict(),
                }
            )
    return {"counts": dict(sorted(counts.items())), "results": results}


def _without_origins(value: object) -> Any:
    if isinstance(value, dict):
        normalized = {
            key: _without_origins(item)
            for key, item in value.items()
            if key not in {"origin", "operand_provenance"}
        }
        if normalized.get("kind") in {"of", "of_percent"}:
            args = normalized.get("args")
            if isinstance(args, list) and args:
                normalized["args"] = [args[0], *sorted(args[1:], key=_stable_json)]
        return normalized
    if isinstance(value, list):
        return [_without_origins(item) for item in value]
    return value


def _stable_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _failure_category(reason: str) -> str:
    lowered = reason.lower()
    if "program outside verified subset" in lowered:
        if any(
            item in lowered
            for item in ("control-flow", "control flow", "alternation", "backward")
        ):
            return "B_structurally_ambiguous_pattern_graph"
        return "A_missing_pattern_instruction_implementation"
    if "program decode failed" in lowered:
        return "E_pattern_decoder_failure"
    if "xor modifier" in lowered:
        return "D_transformation_parameter_recovery_unproven"
    if any(item in lowered for item in ("base64 modifier", "base64wide modifier")):
        return "D_transformation_parameter_recovery_unproven"
    if any(item in lowered for item in ("regular expression", "hex pattern", "chained")):
        return "C_information_lost_pattern"
    if "stack merge" in lowered or "op_j" in lowered:
        return "B_structurally_ambiguous_branch"
    if any(
        item in reason
        for item in (
            "OP_CALL",
            "OP_MATCHES",
            "OP_INDEX_ARRAY",
            "OP_LOOKUP_DICT",
            "OP_STR_TO_BOOL",
            "OP_INT_TO_DBL",
            "OP_OF_FOUND_IN",
            "OP_OF_FOUND_AT",
        )
    ):
        return "A_missing_deterministic_implementation"
    if "disabled" in lowered or "cannot preserve" in lowered:
        return "D_unsupported_or_unrepresentable"
    return "A_missing_deterministic_implementation"


def _select_unresolved(records: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    groups: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    seen_files: set[str] = set()
    for record in records:
        if record.get("evaluation_status") == "pipeline_failure":
            case = {
                "id": record["id"],
                "repository": record["repository"],
                "revision": record["revision"],
                "path": record["path"],
                "rule": None,
                "unresolved_class": "E_parser_or_disassembler_failure",
                "reason": record.get("pipeline_error"),
                "source_sha256": record["source_sha256"],
            }
            groups["E_parser_or_disassembler_failure"].append(case)
            continue
        for rule in record.get("rules", []):
            if rule["recovered"]:
                continue
            if str(record["id"]) in seen_files:
                break
            category = str(rule["failure_category"])
            seen_files.add(str(record["id"]))
            case = {
                "id": record["id"],
                "repository": record["repository"],
                "revision": record["revision"],
                "path": record["path"],
                "rule": rule["identifier"],
                "unresolved_class": _unresolved_class(category),
                "reason": rule["reason"],
                "opcodes": sorted(record.get("opcodes", {})),
                "source_constructs_posthoc": record["source_constructs_posthoc"],
                "source_sha256": record["source_sha256"],
                "compiler_validated": True,
                "source_used_by_recovery": False,
            }
            groups[category].append(case)
    selected: list[dict[str, Any]] = []
    names = sorted(groups)
    per_category = max(1, limit // max(1, len(names)))
    category_counts: Counter[str] = Counter()
    while len(selected) < limit:
        progressed = False
        for name in names:
            if (
                groups[name]
                and category_counts[name] < per_category
                and len(selected) < limit
            ):
                selected.append(groups[name].popleft())
                category_counts[name] += 1
                progressed = True
        if not progressed:
            break
    if len(selected) < limit:
        for name in names:
            while groups[name] and len(selected) < limit:
                selected.append(groups[name].popleft())
    return selected


def _unresolved_class(category: str) -> str:
    return {
        "A_missing_pattern_instruction_implementation": (
            "A_missing_deterministic_implementation"
        ),
        "B_structurally_ambiguous_pattern_graph": "B_structurally_ambiguous",
        "C_information_lost_pattern": "C_information_lost_during_compilation",
        "E_pattern_decoder_failure": "E_parser_or_disassembler_failure",
    }.get(category, category)


def _read_tsv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def _decode_error(value: str) -> str | None:
    if not value:
        return None
    return base64.b64decode(value).decode("utf-8", errors="replace").strip() or None


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True) + "\n")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _unique_bytes(items: list[bytes]) -> list[bytes]:
    seen: set[bytes] = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _peak_rss_bytes() -> int:
    """Return process peak resident memory with platform units normalized."""
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)
