"""Compare the original Mailstrix arena with a recompiled arena.

Uses the project parser only. Does not load either file with libyara.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, "src")

from yaradec.binary.format import STRING_FLAGS_LITERAL
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import disassemble
from yaradec.limits import LARGE_ARTIFACT

ORIGINAL = Path(
    "build/phase16/public-artifacts/objects/sha256/f4/"
    "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
CANDIDATE = Path("build/phase19/recompiled/stage-d.yarc")
OUT = Path("build/phase19/structure-compare.json")
SAMPLE = Path("build/phase19/samples")


def load(path: Path):
    data = path.read_bytes()
    arena = parse_compiled_file(
        data,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
    return data, arena, ruleset


def rule_key(rule) -> tuple[str, str]:
    return (rule.namespace, rule.identifier)


def opcodes_by_rule(arena, ruleset) -> dict[tuple[str, str], tuple[str, ...]]:
    by_index = {rule.index: rule for rule in ruleset.rules}
    current = None
    grouped: dict[tuple[str, str], list[str]] = {}
    for item in disassemble(arena, max_instructions=4_000_000):
        if item.name == "OP_INIT_RULE" and item.rule_index in by_index:
            current = rule_key(by_index[item.rule_index])
            grouped.setdefault(current, [])
        elif current is not None:
            grouped[current].append(item.name)
    return {key: tuple(value) for key, value in grouped.items()}


def bindings(arena, ruleset) -> list[tuple[str, str, str, str]]:
    by_index = {rule.index: rule for rule in ruleset.rules}
    current = None
    rows = []
    for item in disassemble(arena, max_instructions=4_000_000):
        if item.name == "OP_INIT_RULE":
            current = item.rule_index
        elif item.name == "OP_PUSH_RULE" and item.rule_index is not None and current in by_index:
            source = by_index[current]
            target = by_index.get(item.rule_index)
            if target is None:
                continue
            rows.append(
                (source.namespace, source.identifier, target.namespace, target.identifier)
            )
    return rows


def main() -> None:
    original_bytes, original_arena, original = load(ORIGINAL)
    candidate_bytes, candidate_arena, candidate = load(CANDIDATE)
    original_rules = {rule_key(rule): rule for rule in original.rules}
    candidate_rules = {rule_key(rule): rule for rule in candidate.rules}
    original_namespaces = set(original.namespaces)
    candidate_namespaces = {rule.namespace for rule in candidate.rules}
    missing_namespaces = sorted(original_namespaces - candidate_namespaces)
    extra_namespaces = sorted(candidate_namespaces - original_namespaces)
    missing_rules = sorted(set(original_rules) - set(candidate_rules))
    extra_rules = sorted(set(candidate_rules) - set(original_rules))
    string_mismatches = []
    for key, rule in original_rules.items():
        other = candidate_rules.get(key)
        if other is None:
            continue
        left = [(item.identifier, item.flags, item.length) for item in rule.strings]
        right = [(item.identifier, item.flags, item.length) for item in other.strings]
        if left != right and len(string_mismatches) < 20:
            string_mismatches.append(
                {"rule": list(key), "original": len(left), "candidate": len(right)}
            )
    string_mismatch_count = 0
    for key, rule in original_rules.items():
        other = candidate_rules.get(key)
        if other is None:
            continue
        left = [(item.identifier, item.flags, item.length) for item in rule.strings]
        right = [(item.identifier, item.flags, item.length) for item in other.strings]
        if left != right:
            string_mismatch_count += 1
    original_ops = opcodes_by_rule(original_arena, original)
    candidate_ops = opcodes_by_rule(candidate_arena, candidate)
    opcode_mismatch = 0
    opcode_examples = []
    for key, ops in original_ops.items():
        other = candidate_ops.get(key)
        if other != ops:
            opcode_mismatch += 1
            if len(opcode_examples) < 10:
                opcode_examples.append(
                    {
                        "namespace": key[0],
                        "rule": key[1],
                        "original_ops": len(ops),
                        "candidate_ops": None if other is None else len(other),
                    }
                )
    original_refs = bindings(original_arena, original)
    candidate_refs = bindings(candidate_arena, candidate)
    SAMPLE.mkdir(parents=True, exist_ok=True)
    sample_info = None
    for rule in original.rules:
        for item in rule.strings:
            if item.flags & STRING_FLAGS_LITERAL and 8 <= len(item.payload) <= 24:
                (SAMPLE / "literal.bin").write_bytes(item.payload)
                mutated = item.payload[:-1] + bytes([item.payload[-1] ^ 0x01])
                (SAMPLE / "literal-mutated.bin").write_bytes(mutated)
                (SAMPLE / "zeros.bin").write_bytes(b"\x00" * 32)
                sample_info = {
                    "literal_length": len(item.payload),
                    "rule_namespace": rule.namespace,
                    "rule": rule.identifier,
                    "string": item.identifier,
                }
                break
        if sample_info:
            break
    report = {
        "schema": "yaradec.phase19-structure-compare/v1",
        "original_sha256": hashlib.sha256(original_bytes).hexdigest(),
        "candidate_sha256": hashlib.sha256(candidate_bytes).hexdigest(),
        "original_bytes": len(original_bytes),
        "candidate_bytes": len(candidate_bytes),
        "byte_identical": original_bytes == candidate_bytes,
        "original_rules": len(original.rules),
        "candidate_rules": len(candidate.rules),
        "original_namespace_records": len(original.namespaces),
        "candidate_namespaces_with_rules": len(candidate_namespaces),
        "namespaces_only_in_original": missing_namespaces,
        "namespaces_only_in_candidate": extra_namespaces,
        "rules_only_in_original": len(missing_rules),
        "rules_only_in_candidate": len(extra_rules),
        "string_record_mismatches": string_mismatch_count,
        "string_mismatch_examples": string_mismatches,
        "condition_opcode_sequence_mismatches": opcode_mismatch,
        "opcode_mismatch_examples": opcode_examples,
        "original_push_rule_bindings": len(original_refs),
        "candidate_push_rule_bindings": len(candidate_refs),
        "push_rule_bindings_equal": Counter(original_refs) == Counter(candidate_refs),
        "original_externals": [
            {"type": item.type_name, "identifier": item.identifier} for item in original.externals
        ],
        "candidate_externals": [
            {"type": item.type_name, "identifier": item.identifier} for item in candidate.externals
        ],
        "directed_sample": sample_info,
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    printable = {
        key: report[key]
        for key in report
        if key != "namespaces_only_in_original"
    }
    printable["namespaces_only_in_original"] = len(missing_namespaces)
    print(json.dumps(printable, indent=2))


if __name__ == "__main__":
    main()
