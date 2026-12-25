# ruff: noqa: E501
"""Rule-level structural comparison of the original Mailstrix arena and stage-d.

Uses the project parser only. Does not load either file with libyara.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, "src")

from yaradec.binary.format import (
    CODE,
    EXTERNAL_VARIABLES,
    SIZE_EXTERNAL,
    STRING_FLAGS_DOT_ALL,
    STRING_FLAGS_GREEDY_REGEXP,
    STRING_FLAGS_REGEXP,
)
from yaradec.binary.parser import parse_compiled_file, read_c_string
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import Instruction, disassemble
from yaradec.limits import LARGE_ARTIFACT, MAX_CSTRING_BYTES
from yaradec.patterns.decoder import decode_program, pattern_program_refs

ORIGINAL = Path(
    "build/phase16/public-artifacts/objects/sha256/f4/"
    "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
CANDIDATE = Path("build/phase19/recompiled/stage-d.yarc")
OUT = Path("build/phase19_2")


def load(path: Path):
    data = path.read_bytes()
    arena = parse_compiled_file(
        data,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
    return data, arena, ruleset


def externals(arena) -> list[dict[str, object]]:
    blob = arena.section(EXTERNAL_VARIABLES).data
    rows = []
    for index in range(len(blob) // SIZE_EXTERNAL):
        base = index * SIZE_EXTERNAL
        (type_code,) = struct.unpack_from("<i", blob, base)
        if type_code == 0:
            break
        value = blob[base + 8 : base + 16]
        if type_code == 2:
            shown: object = struct.unpack_from("<q", value)[0]
        else:
            shown = value.hex()
        rows.append({"type": type_code, "value": shown})
    return rows


def rule_bodies(instructions: list[Instruction]) -> dict[int, list[Instruction]]:
    bodies: dict[int, list[Instruction]] = {}
    cursor = 0
    while cursor < len(instructions):
        item = instructions[cursor]
        if item.name != "OP_INIT_RULE" or item.rule_index is None:
            cursor += 1
            continue
        body = []
        end = None
        for index in range(cursor + 1, len(instructions)):
            name = instructions[index].name
            if name == "OP_MATCH_RULE":
                end = index
                break
            if name in {"OP_INIT_RULE", "OP_HALT"}:
                break
        if end is None:
            bodies[item.rule_index] = []
            cursor += 1
            continue
        body = instructions[cursor : end + 1]
        bodies[item.rule_index] = body
        cursor = end + 1
    return bodies


def resolve_ref(arena, item: Instruction) -> str | None:
    if item.reference is None:
        return None
    try:
        return read_c_string(arena, item.reference, limit=MAX_CSTRING_BYTES)
    except Exception:
        return None


def normalized(arena, ruleset, body: list[Instruction]) -> list[object]:
    by_index = {rule.index: rule for rule in ruleset.rules}
    if not body:
        return [("missing-body",)]
    origin = body[0].offset
    rows: list[object] = []
    for item in body:
        if item.jump_target is not None:
            rows.append((item.name, "jump", item.jump_target - origin))
        elif item.rule_index is not None:
            rule = by_index.get(item.rule_index)
            target = None if rule is None else (rule.namespace, rule.identifier)
            rows.append((item.name, "rule", target))
        elif item.reference is not None:
            rows.append((item.name, "text", resolve_ref(arena, item)))
        else:
            rows.append((item.name, "imm", item.immediate))
    return rows


def quantifier_class(pattern: str | None) -> str:
    if not pattern or not pattern.startswith("/"):
        return "not_regex"
    body = pattern[1:]
    if body.endswith("/s"):
        body = body[:-2]
    elif body.endswith("/"):
        body = body[:-1]
    greedy = False
    ungreedy = False
    index = 0
    while index < len(body):
        if body[index] == "\\":
            index += 2
            continue
        if body[index] in "*+?":
            if index + 1 < len(body) and body[index + 1] == "?":
                ungreedy = True
                index += 2
            else:
                greedy = True
                index += 1
            continue
        if body[index] == "{":
            close = body.find("}", index)
            if close == -1:
                index += 1
                continue
            if close + 1 < len(body) and body[close + 1] == "?":
                ungreedy = True
            else:
                greedy = True
            index = close + 1
            continue
        index += 1
    if greedy and ungreedy:
        return "mixed"
    if greedy:
        return "greedy"
    if ungreedy:
        return "ungreedy"
    return "no_quantifier"


def program_names(arena, refs: dict[int, tuple[int, int | None]], index: int) -> list[str] | None:
    found = refs.get(index)
    if found is None:
        return None
    forward, backward = found
    names = [item.name for item in decode_program(arena, forward)]
    if backward is not None:
        names.extend(item.name for item in decode_program(arena, backward))
    return names


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    original_bytes, original_arena, original = load(ORIGINAL)
    candidate_bytes, candidate_arena, candidate = load(CANDIDATE)
    original_ins = disassemble(original_arena, max_instructions=4_000_000)
    candidate_ins = disassemble(candidate_arena, max_instructions=4_000_000)
    original_bodies = rule_bodies(original_ins)
    candidate_bodies = rule_bodies(candidate_ins)
    original_rules = {(rule.namespace, rule.identifier): rule for rule in original.rules}
    candidate_rules = {(rule.namespace, rule.identifier): rule for rule in candidate.rules}

    def halt_report(instructions: list[Instruction], code_len: int) -> dict[str, object]:
        halts = [item for item in instructions if item.name == "OP_HALT"]
        targets = []
        for item in instructions:
            if item.jump_target is not None and halts and item.jump_target == halts[-1].offset:
                targets.append(item.name)
        return {
            "count": len(halts),
            "offsets": [item.offset for item in halts],
            "code_length": code_len,
            "final_byte_is_halt": bool(halts) and halts[-1].offset == code_len - 1 and halts[-1].length == 1,
            "jump_opcodes_targeting_final_halt": targets,
        }

    flag_mismatch = []
    meta_mismatch = 0
    string_id_mismatch = 0
    modifier_mismatch = 0
    literal_payload_mismatch = 0
    for key, rule in original_rules.items():
        other = candidate_rules[key]
        if [(item.identifier, item.type_name, item.integer, item.boolean, item.text) for item in rule.metas] != [
            (item.identifier, item.type_name, item.integer, item.boolean, item.text) for item in other.metas
        ]:
            meta_mismatch += 1
        if [item.identifier for item in rule.strings] != [item.identifier for item in other.strings]:
            string_id_mismatch += 1
        if [item.modifiers for item in rule.strings] != [item.modifiers for item in other.strings]:
            modifier_mismatch += 1
        for left_string, right_string in zip(rule.strings, other.strings, strict=False):
            if left_string.source_pattern is None and left_string.payload != right_string.payload:
                literal_payload_mismatch += 1
        if (rule.flags, rule.private, rule.global_rule, rule.disabled, tuple(rule.tags)) != (
            other.flags,
            other.private,
            other.global_rule,
            other.disabled,
            tuple(other.tags),
        ):
            flag_mismatch.append({"namespace": key[0], "rule": key[1]})

    condition_mismatch_count = 0
    condition_examples = []
    for key, rule in original_rules.items():
        other = candidate_rules[key]
        left = normalized(original_arena, original, original_bodies.get(rule.index, []))
        right = normalized(candidate_arena, candidate, candidate_bodies.get(other.index, []))
        if left != right:
            condition_mismatch_count += 1
            if len(condition_examples) < 15:
                condition_examples.append(
                    {"namespace": key[0], "rule": key[1], "original_ops": len(left), "candidate_ops": len(right)}
                )

    original_refs = pattern_program_refs(original_arena)
    candidate_refs = pattern_program_refs(candidate_arena)
    string_flag_rows = []
    for key, rule in original_rules.items():
        other = candidate_rules[key]
        for left_string, right_string in zip(rule.strings, other.strings, strict=False):
            if left_string.flags == right_string.flags and left_string.identifier == right_string.identifier:
                continue
            diff = left_string.flags ^ right_string.flags
            if not diff and left_string.identifier == right_string.identifier:
                continue
            original_names = program_names(original_arena, original_refs, left_string.index)
            candidate_names = program_names(candidate_arena, candidate_refs, right_string.index)
            string_flag_rows.append(
                {
                    "namespace": key[0],
                    "rule": key[1],
                    "string": left_string.identifier,
                    "original_flags": left_string.flags,
                    "candidate_flags": right_string.flags,
                    "greedy_only_original": bool(diff & STRING_FLAGS_GREEDY_REGEXP and left_string.flags & STRING_FLAGS_GREEDY_REGEXP),
                    "dot_all_only_original": bool(diff & STRING_FLAGS_DOT_ALL and left_string.flags & STRING_FLAGS_DOT_ALL),
                    "other_flag_bits": diff & ~(STRING_FLAGS_GREEDY_REGEXP | STRING_FLAGS_DOT_ALL),
                    "original_quantifiers": quantifier_class(left_string.source_pattern),
                    "candidate_quantifiers": quantifier_class(right_string.source_pattern),
                    "original_pattern_sha256": None
                    if left_string.source_pattern is None
                    else hashlib.sha256(left_string.source_pattern.encode()).hexdigest(),
                    "candidate_pattern_sha256": None
                    if right_string.source_pattern is None
                    else hashlib.sha256(right_string.source_pattern.encode()).hexdigest(),
                    "programs_equal": original_names == candidate_names,
                    "original_program_ops": None if original_names is None else len(original_names),
                    "candidate_program_ops": None if candidate_names is None else len(candidate_names),
                    "original_has_greedy_opcode": bool(original_names)
                    and any("GREEDY" in name and "UNGREEDY" not in name for name in original_names),
                    "candidate_has_greedy_opcode": bool(candidate_names)
                    and any("GREEDY" in name and "UNGREEDY" not in name for name in candidate_names),
                    "is_regexp": bool(left_string.flags & STRING_FLAGS_REGEXP),
                }
            )

    imports_original = [
        resolve_ref(original_arena, item) for item in original_ins if item.name == "OP_IMPORT"
    ]
    imports_candidate = [
        resolve_ref(candidate_arena, item) for item in candidate_ins if item.name == "OP_IMPORT"
    ]
    original_body_offsets = {item.offset for body in original_bodies.values() for item in body}
    candidate_body_offsets = {item.offset for body in candidate_bodies.values() for item in body}
    outside_original = Counter(
        item.name for item in original_ins if item.offset not in original_body_offsets
    )
    outside_candidate = Counter(
        item.name for item in candidate_ins if item.offset not in candidate_body_offsets
    )

    report = {
        "schema": "yaradec.phase19-2-structure/v1",
        "original_sha256": hashlib.sha256(original_bytes).hexdigest(),
        "candidate_sha256": hashlib.sha256(candidate_bytes).hexdigest(),
        "original_bytes": len(original_bytes),
        "candidate_bytes": len(candidate_bytes),
        "original_rules": len(original.rules),
        "candidate_rules": len(candidate.rules),
        "rules_only_in_original": len(set(original_rules) - set(candidate_rules)),
        "rules_only_in_candidate": len(set(candidate_rules) - set(original_rules)),
        "original_namespaces": len(original.namespaces),
        "candidate_namespaces_with_rules": len({rule.namespace for rule in candidate.rules}),
        "empty_namespace_records": len(set(original.namespaces) - {rule.namespace for rule in original.rules}),
        "original_halt": halt_report(original_ins, len(original_arena.section(CODE).data)),
        "candidate_halt": halt_report(candidate_ins, len(candidate_arena.section(CODE).data)),
        "condition_body_mismatches": condition_mismatch_count,
        "condition_examples": condition_examples,
        "rule_flag_mismatches": flag_mismatch,
        "meta_mismatches": meta_mismatch,
        "string_identifier_mismatches": string_id_mismatch,
        "modifier_mismatches": modifier_mismatch,
        "literal_payload_mismatches": literal_payload_mismatch,
        "string_flag_rows": string_flag_rows,
        "imports_original": imports_original,
        "imports_candidate": imports_candidate,
        "imports_equal_as_multiset": Counter(imports_original) == Counter(imports_candidate),
        "instructions_outside_rule_bodies_original": dict(outside_original),
        "instructions_outside_rule_bodies_candidate": dict(outside_candidate),
        "externals_original": [
            {"type": item.type_name, "identifier": item.identifier} for item in original.externals
        ],
        "externals_candidate": [
            {"type": item.type_name, "identifier": item.identifier} for item in candidate.externals
        ],
        "external_value_slots_original": externals(original_arena),
        "external_value_slots_candidate": externals(candidate_arena),
        "push_rule_bindings_note": "compared inside condition bodies as namespace/identifier pairs",
    }
    (OUT / "structure.json").write_text(json.dumps(report, indent=2) + "\n")
    printable = dict(report)
    printable["string_flag_rows"] = len(string_flag_rows)
    printable["condition_examples"] = condition_examples
    print(json.dumps(printable, indent=2))


if __name__ == "__main__":
    main()
