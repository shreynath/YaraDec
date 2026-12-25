"""File-level inventory for unresolved compiled pattern and condition blockers."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from yaradec.binary.format import (
    AC_STATE_MATCHES_POOL,
    RE_CODE,
    SIZE_STRING,
    STRING_FLAGS_BASE64,
    STRING_FLAGS_BASE64_WIDE,
    STRING_FLAGS_CHAIN_PART,
    STRING_FLAGS_CHAIN_TAIL,
    STRING_FLAGS_HEXADECIMAL,
    STRING_FLAGS_REGEXP,
    STRING_FLAGS_XOR,
    STRINGS,
)
from yaradec.binary.parser import read_ref
from yaradec.patterns.decoder import decode_program
from yaradec.pipeline import recover_bytes


def build_failure_inventory(
    records_path: Path,
    compiled_root: Path,
    output: Path,
) -> dict[str, object]:
    records = [json.loads(line) for line in records_path.read_text().splitlines() if line]
    empty_artifacts = [
        item
        for item in records
        if item.get("evaluation_status") == "empty_compiled_artifact"
    ]
    unresolved = [
        item
        for item in records
        if item.get("status") == "compiled"
        and item.get("evaluation_status") != "verified_normalized_identity"
        and item.get("evaluation_status") != "recovered_pending_exact_recompile"
        and item.get("evaluation_status") != "empty_compiled_artifact"
    ]
    file_records: list[dict[str, object]] = []
    feature_files: dict[str, set[str]] = defaultdict(set)
    exclusive_files: dict[str, set[str]] = defaultdict(set)
    combinations: Counter[tuple[str, ...]] = Counter()
    blocker_instances: Counter[str] = Counter()
    opcode_combinations: Counter[tuple[str, ...]] = Counter()
    taxonomy_files: dict[str, set[str]] = defaultdict(set)
    for record in unresolved:
        identifier = str(record["id"])
        compiled = (
            compiled_root
            / str(record["repository"])
            / "compiled"
            / f"{identifier}.yarc"
        )
        recovery = recover_bytes(compiled.read_bytes())
        programs = _programs_by_string(recovery.arena)
        blockers: list[dict[str, object]] = []
        frozen_rules = {
            str(item.get("identifier")): item
            for item in record.get("rules", [])
            if isinstance(item, dict)
        }
        for outcome in recovery.outcomes:
            frozen_rule = frozen_rules.get(outcome.rule.identifier, {})
            frozen_patterns = [
                item
                for item in frozen_rule.get("patterns", [])
                if isinstance(item, dict) and not item.get("recovered")
            ]
            selected: list[tuple[Any, str]] = []
            used_indices: set[int] = set()
            for frozen in frozen_patterns:
                match = next(
                    (
                        item
                        for item in outcome.rule.strings
                        if item.index not in used_indices
                        and item.identifier == frozen.get("identifier")
                        and _family(item.flags) == frozen.get("family")
                    ),
                    None,
                )
                if match is not None:
                    used_indices.add(match.index)
                    selected.append((match, str(frozen.get("reason") or "")))
            if not frozen_patterns:
                selected = [
                    (item, item.unsupported_reason or "")
                    for item in outcome.rule.strings
                    if not item.supported
                ]
            for string, frozen_reason in selected:
                candidates = programs.get(string.index, [])
                forward_ops = sorted(
                    {
                        item.name
                        for candidate in candidates
                        for item in candidate.get("forward", [])
                    }
                )
                backward_ops = sorted(
                    {
                        item.name
                        for candidate in candidates
                        for item in candidate.get("backward", [])
                    }
                )
                features = _features(
                    string.flags,
                    frozen_reason,
                    forward_ops,
                    backward_ops,
                )
                blocker_instances.update(features)
                opcode_combinations[tuple(sorted(set(forward_ops + backward_ops)))] += 1
                blockers.append(
                    {
                        "rule": outcome.rule.identifier,
                        "string_index": string.index,
                        "string_identifier": string.identifier,
                        "family": _family(string.flags),
                        "reason": frozen_reason,
                        "features": features,
                        "taxonomy": _taxonomy(features),
                        "forward_opcodes": forward_ops,
                        "backward_opcodes": backward_ops,
                        "program_candidates": len(candidates),
                        "flags": string.flags,
                    }
                )
            frozen_rule_unrecovered = frozen_rule.get("recovered") is False
            if (frozen_rule_unrecovered or not outcome.supported) and not selected:
                blockers.append(
                    {
                        "rule": outcome.rule.identifier,
                        "string_index": None,
                        "string_identifier": None,
                        "family": "condition",
                        "reason": outcome.reason,
                        "features": ["unsupported_condition_vm"],
                        "taxonomy": ["D_unsupported_representation_or_investigation"],
                        "forward_opcodes": [],
                        "backward_opcodes": [],
                        "program_candidates": 0,
                        "flags": None,
                    }
                )
                blocker_instances["unsupported_condition_vm"] += 1
        if not blockers and recovery.empty_artifact is not None:
            blockers.append(
                {
                    "rule": None,
                    "string_index": None,
                    "string_identifier": None,
                    "family": "ruleset",
                    "reason": "valid compiled arena intentionally contains zero rule records",
                    "features": ["empty_compiled_artifact"],
                    "taxonomy": ["non_recovery_input_classification"],
                    "forward_opcodes": [],
                    "backward_opcodes": [],
                    "program_candidates": 0,
                    "flags": None,
                }
            )
            blocker_instances["empty_compiled_artifact"] += 1
        if not blockers and record.get("evaluation_status") == "recovered_compile_failed":
            blockers.append(
                {
                    "rule": None,
                    "string_index": None,
                    "string_identifier": None,
                    "family": "acceptance_gate",
                    "reason": record.get("exact_recompile_error"),
                    "features": ["exact_recompile_failure"],
                    "taxonomy": ["E_implementation_defect"],
                    "forward_opcodes": [],
                    "backward_opcodes": [],
                    "program_candidates": 0,
                    "flags": None,
                }
            )
            blocker_instances["exact_recompile_failure"] += 1
        if not blockers and record.get("evaluation_status") == "normalized_identity_mismatch":
            blockers.append(
                {
                    "rule": None,
                    "string_index": None,
                    "string_identifier": None,
                    "family": "acceptance_gate",
                    "reason": "exact candidate failed normalized identity gates",
                    "features": ["normalized_identity_mismatch"],
                    "taxonomy": ["E_implementation_defect"],
                    "forward_opcodes": [],
                    "backward_opcodes": [],
                    "program_candidates": 0,
                    "flags": None,
                }
            )
            blocker_instances["normalized_identity_mismatch"] += 1
        feature_values: set[str] = set()
        for blocker in blockers:
            values = blocker.get("features")
            if isinstance(values, list):
                feature_values.update(str(feature) for feature in values)
        file_features = sorted(feature_values)
        combinations[tuple(file_features)] += 1
        for feature in file_features:
            feature_files[feature].add(identifier)
        for blocker in blockers:
            taxonomy = blocker.get("taxonomy")
            if isinstance(taxonomy, list):
                for category in taxonomy:
                    taxonomy_files[str(category)].add(identifier)
        if len(file_features) == 1:
            exclusive_files[file_features[0]].add(identifier)
        graph_topologies = sorted(
            topology
            for blocker in blockers
            if (topology := _topology(blocker)) is not None
        )
        file_records.append(
            {
                "id": identifier,
                "repository": record["repository"],
                "revision": record["revision"],
                "path": record["path"],
                "source_sha256": record["source_sha256"],
                "blocker_count": len(blockers),
                "features": file_features,
                "graph_topologies": sorted(set(graph_topologies)),
                "dependency_matrix": _dependency_matrix(blockers, file_features),
                "blockers": blockers,
            }
        )
    priority = sorted(
        (
            {
                "feature": feature,
                "files_involving_feature": len(files),
                "files_exclusively_blocked": len(exclusive_files.get(feature, set())),
            }
            for feature, files in feature_files.items()
        ),
        key=lambda item: (
            -int(str(item["files_exclusively_blocked"])),
            -int(str(item["files_involving_feature"])),
            str(item["feature"]),
        ),
    )
    report: dict[str, object] = {
        "schema_version": 1,
        "source_used_for_recovery": False,
        "formal_equivalence": False,
        "compiled_files": sum(item.get("status") == "compiled" for item in records),
        "classified_empty_artifacts": len(empty_artifacts),
        "empty_artifact_ids": sorted(str(item["id"]) for item in empty_artifacts),
        "unresolved_files": len(file_records),
        "files_counted_once": len({str(item["id"]) for item in file_records}),
        "blocker_instances": dict(sorted(blocker_instances.items())),
        "taxonomy_files": {
            category: len(files) for category, files in sorted(taxonomy_files.items())
        },
        "taxonomy_definitions": {
            "A_verified_recoverable_not_implemented": (
                "Compiler semantics are understood and a deterministic implementation is missing."
            ),
            "B_potentially_recoverable_structured_graph": (
                "Compiled graph state appears sufficient; reduction or representation "
                "is incomplete."
            ),
            "C_proven_information_loss": (
                "A controlled collision demonstrates distinct semantics with identical "
                "relevant state."
            ),
            "D_unsupported_representation_or_investigation": (
                "Distinguishing state may survive, but a sound inverse or representation "
                "is unproven."
            ),
            "E_implementation_defect": "A parser or decoder failure prevents classification.",
        },
        "feature_priority": priority,
        "feature_combinations": [
            {"features": list(features), "files": count}
            for features, count in combinations.most_common()
        ],
        "opcode_combinations": [
            {"opcodes": list(opcodes), "blockers": count}
            for opcodes, count in opcode_combinations.most_common()
        ],
        "files": file_records,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n")
    return report


def _programs_by_string(arena: Any) -> dict[int, list[dict[str, Any]]]:
    pool = arena.section(AC_STATE_MATCHES_POOL).data
    result: dict[int, list[dict[str, Any]]] = defaultdict(list)
    if len(pool) % 40:
        return result
    for base in range(0, len(pool), 40):
        string_ref = read_ref(pool, base)
        forward_ref = read_ref(pool, base + 8)
        backward_ref = read_ref(pool, base + 16)
        if (
            string_ref.buffer_id != STRINGS
            or string_ref.offset % SIZE_STRING
            or forward_ref.buffer_id != RE_CODE
        ):
            continue
        candidate: dict[str, Any] = {"forward": [], "backward": []}
        try:
            candidate["forward"] = decode_program(arena, forward_ref.offset)
            if backward_ref.buffer_id == RE_CODE:
                candidate["backward"] = decode_program(arena, backward_ref.offset)
        except Exception as exc:  # inventory records decoder failures as data
            candidate["error"] = f"{type(exc).__name__}: {exc}"
        result[string_ref.offset // SIZE_STRING].append(candidate)
    return result


def _features(
    flags: int,
    reason: str,
    forward: list[str],
    backward: list[str],
) -> list[str]:
    features: set[str] = set()
    opcodes = set(forward + backward)
    if flags & STRING_FLAGS_XOR:
        features.add("xor_transformation")
    if flags & STRING_FLAGS_BASE64:
        features.add("base64_transformation")
    if flags & STRING_FLAGS_BASE64_WIDE:
        features.add("base64wide_transformation")
    if flags & (STRING_FLAGS_CHAIN_PART | STRING_FLAGS_CHAIN_TAIL):
        features.add("fragment_chain")
    if {"NOT_LITERAL", "MASKED_NOT_LITERAL"} & opcodes:
        features.add("negated_literal")
    if {"MASKED_LITERAL", "MASKED_NOT_LITERAL"} & opcodes:
        features.add("masked_literal")
    if {"ANCHOR_START", "ANCHOR_END", "WORD_BOUNDARY", "NON_WORD_BOUNDARY"} & opcodes:
        features.add("assertion_or_boundary")
    if {"REPEAT_START_GREEDY", "REPEAT_END_GREEDY", "REPEAT_START_UNGREEDY",
        "REPEAT_END_UNGREEDY"} & opcodes:
        features.add("bounded_or_nested_repetition")
    if any(item in opcodes for item in ("SPLIT_A", "SPLIT_B", "JUMP")):
        features.add("branch_graph")
    if any(item.startswith("REPEAT_ANY") for item in backward):
        features.add("backward_bounded_gap")
    if any(item in backward for item in ("SPLIT_A", "SPLIT_B", "JUMP")):
        features.add("backward_control_flow")
    if "decode failed" in reason:
        features.add("decoder_failure")
    if not features:
        features.add("unclassified_pattern")
    return sorted(features)


def _family(flags: int) -> str:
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
    return "other"


def _taxonomy(features: list[str]) -> list[str]:
    categories: set[str] = set()
    if any(
        item in features
        for item in (
            "decoder_failure",
            "exact_recompile_failure",
            "normalized_identity_mismatch",
        )
    ):
        categories.add("E_implementation_defect")
    if any(
        item in features
        for item in (
            "branch_graph",
            "backward_control_flow",
            "backward_bounded_gap",
            "bounded_or_nested_repetition",
            "fragment_chain",
            "assertion_or_boundary",
        )
    ):
        categories.add("B_potentially_recoverable_structured_graph")
    if any(
        item in features
        for item in ("masked_literal", "negated_literal")
    ):
        categories.add("A_verified_recoverable_not_implemented")
    if any(
        item in features
        for item in (
            "xor_transformation",
            "base64_transformation",
            "base64wide_transformation",
            "unsupported_condition_vm",
            "unclassified_pattern",
            "empty_or_unrepresentable_ruleset",
        )
    ):
        categories.add("D_unsupported_representation_or_investigation")
    return sorted(categories or {"D_unsupported_representation_or_investigation"})


def _topology(blocker: dict[str, object]) -> str | None:
    forward = set(_strings(blocker.get("forward_opcodes")))
    backward = set(_strings(blocker.get("backward_opcodes")))
    opcodes = forward | backward
    has_repeat = any(item.startswith("REPEAT_") for item in opcodes)
    has_branch = bool({"SPLIT_A", "SPLIT_B", "JUMP"} & opcodes)
    has_backward_control = bool({"SPLIT_A", "SPLIT_B", "JUMP"} & backward)
    if has_repeat and has_backward_control:
        return "backward_repetition_with_branching"
    if has_repeat and has_branch:
        return "forward_repetition_with_branching"
    if has_repeat:
        return "structured_repetition"
    if has_backward_control:
        return "backward_branch_graph"
    if has_branch:
        return "forward_branch_graph"
    if opcodes:
        return "linear_verifier"
    return None


def _dependency_matrix(
    blockers: list[dict[str, object]], file_features: list[str]
) -> list[dict[str, object]]:
    blocker_features = [
        set(_strings(blocker.get("features")))
        for blocker in blockers
    ]
    result = []
    for feature in file_features:
        other_groups = sorted(
            {
                tuple(sorted(features - {feature}))
                for features in blocker_features
                if feature not in features or features - {feature}
            }
        )
        result.append(
            {
                "feature": feature,
                "sole_file_feature": len(file_features) == 1,
                "present_in_every_blocker": bool(blocker_features)
                and all(feature in features for features in blocker_features),
                "other_blocker_feature_groups": [list(items) for items in other_groups],
                "engineering_difficulty": _difficulty(feature),
                "evidence": (
                    f"{sum(feature in features for features in blocker_features)} of "
                    f"{len(blocker_features)} blocker instances carry this feature"
                ),
            }
        )
    return result


def _difficulty(feature: str) -> str:
    if feature in {"decoder_failure", "masked_literal", "negated_literal"}:
        return "low"
    if feature in {"bounded_or_nested_repetition", "backward_bounded_gap"}:
        return "medium"
    if feature in {"branch_graph", "backward_control_flow", "fragment_chain"}:
        return "high"
    if feature in {"exact_recompile_failure", "normalized_identity_mismatch"}:
        return "medium"
    if feature in {
        "xor_transformation",
        "base64_transformation",
        "base64wide_transformation",
        "unsupported_condition_vm",
    }:
        return "research"
    return "unknown"


def _strings(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value]
