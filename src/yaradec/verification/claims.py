"""Versioned, scoped artifact claims; historical per-rule EXACT remains narrow."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from yaradec.analysis.symbolic import recover_conditions
from yaradec.binary.format import EXTERNAL_VARIABLES, RULES
from yaradec.binary.parser import parse_compiled_file, read_c_string
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import disassemble
from yaradec.limits import LARGE_ARTIFACT
from yaradec.verification import ruleset_diff as body
from yaradec.verification.environment_compare import compare_environment


def _typed_shape(value: Any) -> Any:
    """Remove only nonsemantic bytecode locations; preserve kinds and payloads."""
    if isinstance(value, dict):
        return {
            key: _typed_shape(item)
            for key, item in value.items()
            if key not in {"origin", "operand_provenance"}
        }
    if isinstance(value, list):
        return [_typed_shape(item) for item in value]
    return value


def compare_artifacts(
    left_path: Path,
    right_path: Path,
    *,
    left_config: dict[str, Any] | None = None,
    right_config: dict[str, Any] | None = None,
    greedy_allowlist: set[tuple[str, str, str]] | None = None,
    include_typed_ir: bool = True,
) -> dict[str, Any]:
    """Compute new body properties and independently decoded global environment.

    No proof or runtime evidence is inferred from equality. Callers must attach
    hash-bound evidence separately. This function never claims universal semantics.
    """
    loaded = []
    instruction_sets = []
    ir_sets = []
    imports = []
    for path in (left_path, right_path):
        if path.stat().st_size > LARGE_ARTIFACT.max_file_bytes:
            raise ValueError("artifact exceeds bounded comparison profile")
        arena = parse_compiled_file(
            path.read_bytes(),
            max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
            max_relocations=LARGE_ARTIFACT.max_relocations,
        )
        rules = decode_ruleset(arena, retain_pattern_evidence=False)
        instructions = disassemble(arena, max_instructions=4_000_000)
        loaded.append((arena, rules))
        instruction_sets.append(instructions)
        imports.append(
            [
                read_c_string(arena, i.reference, limit=1024 * 1024)
                for i in instructions
                if i.name == "OP_IMPORT" and i.reference is not None
            ]
        )
        ir_sets.append(
            {
                r.rule_index: r.expression.to_dict() if r.expression is not None else None
                for r in recover_conditions(arena, rules, instructions).rules
            }
            if include_typed_ir
            else {}
        )
    compared = body.compare_rules(*loaded[0], *loaded[1], greedy_allowlist=greedy_allowlist)
    bodies = [body._bodies(ins) for ins in instruction_sets]
    indexes = []
    for _, rules in loaded:
        grouped: dict[tuple[str, str], list[Any]] = {}
        for record in rules.rules:
            grouped.setdefault((record.namespace, record.identifier), []).append(record)
        indexes.append(grouped)
    environment = compare_environment(
        left_path, right_path, left_config=left_config, right_config=right_config
    )
    module_status = (
        "IMPORT_SEQUENCE_EQUAL"
        if imports[0] == imports[1]
        else "DEPENDENCY_SET_EQUAL_SEQUENCE_DIFFER"
        if set(imports[0]) == set(imports[1])
        else "DEPENDENCIES_DIFFER"
    )
    environment["module_imports"] = module_status
    if module_status != "IMPORT_SEQUENCE_EQUAL":
        environment["environment_compatible"] = False
    rows = []
    for result in compared:
        key = (result.namespace, result.identifier)
        pair = [
            index.get(key, [])[result.ordinal] if len(index.get(key, [])) > result.ordinal else None
            for index in indexes
        ]
        reasons = result.reasons
        condition_reasons = [
            r for r in reasons if r in ("condition", "condition_boundary", "of_set_order")
        ]
        pattern_reasons = [
            r
            for r in reasons
            if r.startswith(("string", "pattern_program"))
            or r in ("greedy_flag", "hex_wildcard_opcode", "literal_regexp")
        ]
        refs = []
        external_dependencies = []
        for side, rule in enumerate(pair):
            _, rules = loaded[side]
            reference_ids = []
            names = []
            for i in bodies[side].get(rule.index if rule else -1, []) or []:
                if i.name == "OP_PUSH_RULE" and i.rule_index is not None:
                    if 0 <= i.rule_index < len(rules.rules):
                        target = rules.rules[i.rule_index]
                        reference_ids.append((target.namespace, target.identifier))
                    else:
                        reference_ids.append(("INVALID", str(i.rule_index)))
                elif i.reference and i.reference.buffer_id == RULES:
                    idx = i.reference.offset // 56
                    ref_target = rules.rules[idx] if idx < len(rules.rules) else None
                    reference_ids.append(
                        (ref_target.namespace, ref_target.identifier)
                        if ref_target
                        else ("INVALID", str(idx))
                    )
                if i.reference and i.reference.buffer_id == EXTERNAL_VARIABLES:
                    idx = i.reference.offset // 24
                    names.append(
                        rules.externals[idx].identifier if idx < len(rules.externals) else "INVALID"
                    )
            refs.append(reference_ids)
            external_dependencies.append(sorted(set(names)))
        ir_status = "NOT_EVALUATED"
        raw_ir_status = "NOT_EVALUATED"
        if include_typed_ir and pair[0] is not None and pair[1] is not None:
            a, b = ir_sets[0].get(pair[0].index), ir_sets[1].get(pair[1].index)
            raw_ir_status = (
                "UNAVAILABLE" if a is None or b is None else "EQUAL" if a == b else "DIFFER"
            )
            ir_status = (
                "UNAVAILABLE"
                if a is None or b is None
                else "EQUAL"
                if _typed_shape(a) == _typed_shape(b)
                else "DIFFER"
            )

        def component(relevant: list[str]) -> str:
            if not all(pair):
                return "MISSING"
            return "EQUAL" if not relevant else "DIFFER_REQUIRES_CLASSIFICATION"

        rows.append(
            {
                "namespace": result.namespace,
                "identifier": result.identifier,
                "ordinal": result.ordinal,
                "historical_label_scope": "rule-body-only",
                "rule_body_structure": result.status,
                "raw_reasons": list(reasons),
                "condition_structure": component(condition_reasons),
                "typed_condition_ir": ir_status,
                "typed_ir_including_locations": raw_ir_status,
                "pattern_structure": component(pattern_reasons),
                "rule_references": "EQUAL" if refs[0] == refs[1] and all(pair) else "DIFFER",
                "namespace_identity": "EQUAL" if all(pair) else "DIFFER",
                "external_dependencies": {
                    "left": external_dependencies[0],
                    "right": external_dependencies[1],
                },
                "external_defaults": environment["external_defaults"]["status"],
                "environment_compatible": environment["environment_compatible"],
                "module_dependencies": module_status,
                "runtime_configuration": environment["runtime_configuration"],
                "restricted_proofs": [],
                "finite_runtime_observations": {"status": "NOT_ATTACHED"},
                "final_bounded_claim": "STRUCTURAL_EVIDENCE_ONLY",
                "whole_artifact_semantic_acceptance": "INCONCLUSIVE",
            }
        )
    return {
        "schema": "yaradec.artifact-claims/v2",
        "rules": rows,
        "environment": environment,
        "imports": {"left": imports[0], "right": imports[1], "status": module_status},
        "rule_body_counts": dict(Counter(r["rule_body_structure"] for r in rows)),
        "whole_artifact_semantic_acceptance": "INCONCLUSIVE",
        "independence": {
            "external_reader": "standard library only",
            "rule_layer": "shares primary parser/disassembler/pattern definitions/IR",
        },
        "limitations": [
            "rule body equality is not environment equality",
            "declared configuration is not attestation",
            "no universal or resource-error equivalence",
        ],
    }
