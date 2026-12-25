"""Inventory Mailstrix source-render failures without writing recovered source.

The output is structural: identifiers, offsets, opcode names, and reachability.
Literal operands are not stored.
"""

from __future__ import annotations

import json
import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, "src")

from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.errors import DecodeError
from yaradec.limits import LARGE_ARTIFACT
from yaradec.patterns.decoder import decode_program, pattern_program_refs
from yaradec.patterns.graph import build_pattern_graph

ARTIFACT = Path(
    "build/phase16/public-artifacts/objects/sha256/f4/"
    "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
OUT = Path("build/phase18/failure-inventory.json")


def _edges(instructions: list) -> dict[int, list[int]]:
    successors: dict[int, list[int]] = {}
    by_offset = {item.offset: item for item in instructions}
    for index, item in enumerate(instructions):
        following = instructions[index + 1].offset if index + 1 < len(instructions) else None
        targets: list[int] = []
        if item.name == "MATCH":
            targets = []
        elif item.name in {"SPLIT_A", "SPLIT_B"}:
            targets = [following, item.offset + struct.unpack("<h", item.operand[1:])[0]]
        elif item.name == "JUMP":
            targets = [item.offset + struct.unpack("<h", item.operand)[0]]
        elif item.name.startswith("REPEAT_ANY"):
            targets = [item.offset, following]
        elif item.name.startswith("REPEAT_START"):
            minimum, _maximum, relative = struct.unpack("<HHi", item.operand)
            targets = [following]
            if minimum == 0:
                targets.append(item.offset + relative)
        elif item.name.startswith("REPEAT_END"):
            _minimum, _maximum, relative = struct.unpack("<HHi", item.operand)
            targets = [item.offset + relative, following]
        else:
            targets = [following]
        successors[item.offset] = [target for target in targets if target in by_offset]
    return successors


def _reachable(entry: int, successors: dict[int, list[int]]) -> set[int]:
    pending = [entry]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(successors.get(current, ()))
    return seen


def _span_signature(names: list[str]) -> str:
    collapsed: list[str] = []
    for name in names:
        if not collapsed or collapsed[-1] != name:
            collapsed.append(name)
    return ">".join(collapsed)


def describe_program(program: list, *, role: str) -> dict[str, object]:
    try:
        build_pattern_graph(program, direction="forward" if role == "forward" else "backward")
    except DecodeError as exc:
        error = str(exc)
    else:
        return {"role": role, "instructions": len(program), "status": "graph-built"}
    successors = _edges(program)
    reached = _reachable(program[0].offset, successors)
    missed = [item for item in program if item.offset not in reached]
    incoming_outside = []
    for item in missed:
        if item.name in {"SPLIT_A", "SPLIT_B", "JUMP"} or item.name.startswith("REPEAT_"):
            incoming_outside.append(item.name)
    jumped_from_reached = 0
    for item in program:
        if item.offset not in reached:
            continue
        for target in successors.get(item.offset, []):
            if target not in reached:
                jumped_from_reached += 1
    targets_before_entry = 0
    entry = program[0].offset
    end = program[-1].offset
    for item in missed:
        relative = None
        if item.name in {"SPLIT_A", "SPLIT_B"}:
            relative = struct.unpack("<h", item.operand[1:])[0]
        elif item.name == "JUMP":
            relative = struct.unpack("<h", item.operand)[0]
        elif item.name.startswith("REPEAT_START") or item.name.startswith("REPEAT_END"):
            relative = struct.unpack("<HHi", item.operand)[2]
        if relative is not None and item.offset + relative < entry:
            targets_before_entry += 1
    return {
        "role": role,
        "status": "unreachable" if "unreachable" in error else "other-graph-error",
        "error": error[:240],
        "instructions": len(program),
        "entry_opcode": program[0].name,
        "span": [entry, end],
        "unreachable_count": len(missed),
        "unreachable_opcodes": _span_signature([item.name for item in missed]),
        "unreachable_offsets": [item.offset for item in missed[:12]],
        "missed_control_opcodes": incoming_outside[:8],
        "reachable_edges_into_missed": jumped_from_reached,
        "missed_targets_before_entry": targets_before_entry,
    }


def main() -> None:
    data = ARTIFACT.read_bytes()
    arena = parse_compiled_file(
        data,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
    refs = pattern_program_refs(arena)
    records = []
    unsupported_in_rendered = 0
    rendered_rules = 0
    for rule in ruleset.rules:
        blocking = []
        internal_unsupported = []
        for string in rule.strings:
            if string.supported:
                continue
            entry = {
                "string": string.identifier,
                "index": string.index,
                "internal_fragment": string.internal_fragment,
                "flags": string.flags,
                "reason": string.unsupported_reason,
                "has_payload": bool(string.payload),
                "chained_to": string.chained_to_index,
            }
            if string.internal_fragment:
                internal_unsupported.append(entry)
            else:
                blocking.append(entry)
        if not blocking:
            rendered_rules += 1
            unsupported_in_rendered += len(internal_unsupported)
            if internal_unsupported:
                records.append(
                    {
                        "namespace": rule.namespace,
                        "rule": rule.identifier,
                        "blocks_rule": False,
                        "strings": internal_unsupported,
                    }
                )
            continue
        records.append(
            {
                "namespace": rule.namespace,
                "rule": rule.identifier,
                "blocks_rule": True,
                "strings": blocking + internal_unsupported,
            }
        )
    # Pattern structure for every unsupported non-payload regexp/hex string.
    by_index = {string.index: string for rule in ruleset.rules for string in rule.strings}
    structures = []
    signatures: Counter[str] = Counter()
    for record in records:
        for string in record["strings"]:
            if string["has_payload"] or "unreachable" not in (string["reason"] or ""):
                continue
            offsets = refs.get(string["index"])
            if offsets is None:
                structures.append({"string_index": string["index"], "refs": None})
                continue
            forward, backward = offsets
            described = [describe_program(decode_program(arena, forward), role="forward")]
            if backward is not None:
                described.append(
                    describe_program(decode_program(arena, backward), role="backward")
                )
            signature = "|".join(
                f"{item['role']}:{item.get('unreachable_opcodes', item['status'])}"
                for item in described
            )
            signatures[signature] += 1
            structures.append(
                {
                    "namespace": record["namespace"],
                    "rule": record["rule"],
                    "string": string["string"],
                    "index": string["index"],
                    "internal_fragment": string["internal_fragment"],
                    "blocks_rule": record["blocks_rule"] and not string["internal_fragment"],
                    "forward_offset": forward,
                    "backward_offset": backward,
                    "programs": described,
                    "signature": signature,
                }
            )
    report = {
        "schema": "yaradec.phase18-failure-inventory/v1",
        "sha256": "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700",
        "rules": len(ruleset.rules),
        "strings": sum(len(rule.strings) for rule in ruleset.rules),
        "unsupported_strings": sum(
            1 for rule in ruleset.rules for string in rule.strings if not string.supported
        ),
        "rules_blocked_by_unsupported_string": sum(1 for item in records if item["blocks_rule"]),
        "internal_unsupported_in_otherwise_rendered_rules": unsupported_in_rendered,
        "rendered_rules_ignoring_internal_fragments": rendered_rules,
        "signature_counts": signatures.most_common(),
        "blocked_rules": [item for item in records if item["blocks_rule"]],
        "internal_only": [item for item in records if not item["blocks_rule"]],
        "program_structures": structures,
    }
    # by_index kept so a missing string index is obvious during debugging.
    report["string_records"] = len(by_index)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n")
    print(
        json.dumps(
            {
                "rules": report["rules"],
                "strings": report["strings"],
                "unsupported_strings": report["unsupported_strings"],
                "blocked_rules": report["rules_blocked_by_unsupported_string"],
                "internal_unsupported_in_rendered_rules": unsupported_in_rendered,
                "signatures": report["signature_counts"][:12],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
