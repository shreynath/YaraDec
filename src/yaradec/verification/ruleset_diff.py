# ruff: noqa: E501
"""Normalized comparison of two decoded YARA arenas.

The arena parser, opcode widths, and pattern-opcode widths are shared with
the decompiler. This module does not import the symbolic executor or the
source renderer. Jump distances and table references are compared as semantic
identities. A GREEDY_REGEXP bit is ignored only when the caller supplies that
string in ``greedy_allowlist`` and the verifier graphs match.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from yaradec.binary.format import (
    EXTERNAL_VARIABLES,
    NAMESPACES,
    RE_CODE,
    RULES,
    SIZE_RULE,
    SIZE_STRING,
    STRING_FLAGS_DOT_ALL,
    STRING_FLAGS_GREEDY_REGEXP,
    STRING_FLAGS_LITERAL,
    STRINGS,
    SZ_POOL,
)
from yaradec.binary.parser import ArenaFile, ArenaRef, read_c_string
from yaradec.binary.structures import RuleRecord, RuleSet, StringRecord
from yaradec.disassembler.decoder import Instruction, disassemble
from yaradec.limits import MAX_CSTRING_BYTES
from yaradec.patterns.decoder import _OPS, PatternProgramReference, pattern_program_candidates

_ARENAS: dict[int, ArenaFile] = {}
_PROGRAMS: dict[int, dict[int, list[PatternProgramReference]]] = {}

EXACT = "exact"
NORMALIZED = "normalized_nonobservable"
RESTRICTED = "restricted_semantic_proof"
DISCREPANCY = "matching_relevant_discrepancy"
INCONCLUSIVE = "inconclusive"
MISSING = "missing"
_PROOF = frozenset({"of_set_order", "hex_wildcard_opcode", "literal_regexp"})


@dataclass(frozen=True)
class RuleComparison:
    namespace: str
    identifier: str
    ordinal: int
    status: str
    reasons: tuple[str, ...]


def compare_rules(
    left_arena: ArenaFile,
    left: RuleSet,
    right_arena: ArenaFile,
    right: RuleSet,
    *,
    greedy_allowlist: set[tuple[str, str, str]] | None = None,
    max_instructions: int = 4_000_000,
) -> list[RuleComparison]:
    """Compare rule bodies only; EXACT does not compare external default values.

    Duplicate names in one namespace stay in source order. Use compare_artifacts
    for separately scoped scan-environment properties and bounded claims.
    """
    allow = greedy_allowlist or set()
    _ARENAS[id(left)] = left_arena
    _ARENAS[id(right)] = right_arena
    left_bodies = _bodies(disassemble(left_arena, max_instructions=max_instructions))
    right_bodies = _bodies(disassemble(right_arena, max_instructions=max_instructions))
    left_programs = _program_hashes(left_arena)
    right_programs = _program_hashes(right_arena)
    left_rules = _by_index(left)
    right_rules = _by_index(right)
    grouped_right = _group(right)
    used = {key: 0 for key in grouped_right}
    results: list[RuleComparison] = []
    seen = {key: 0 for key in _group(left)}
    for rule in left.rules:
        key = (rule.namespace, rule.identifier)
        ordinal = seen[key]
        seen[key] = ordinal + 1
        others = grouped_right.get(key, [])
        if ordinal >= len(others):
            results.append(RuleComparison(rule.namespace, rule.identifier, ordinal, MISSING, ("missing_candidate",)))
            continue
        other = others[ordinal]
        used[key] = used.get(key, 0) + 1
        results.append(
            _one(
                rule,
                other,
                ordinal,
                left,
                right,
                left_rules,
                right_rules,
                left_bodies,
                right_bodies,
                left_programs,
                right_programs,
                allow,
            )
        )
    for key, rules in grouped_right.items():
        for ordinal in range(used.get(key, 0), len(rules)):
            rule = rules[ordinal]
            results.append(RuleComparison(rule.namespace, rule.identifier, ordinal, MISSING, ("missing_original",)))
    return results


def _one(
    rule: RuleRecord,
    other: RuleRecord,
    ordinal: int,
    left: RuleSet,
    right: RuleSet,
    left_rules: dict[int, RuleRecord],
    right_rules: dict[int, RuleRecord],
    left_bodies: dict[int, list[Instruction] | None],
    right_bodies: dict[int, list[Instruction] | None],
    left_programs: dict[int, tuple[str, str]],
    right_programs: dict[int, tuple[str, str]],
    allow: set[tuple[str, str, str]],
) -> RuleComparison:
    reasons: list[str] = []
    if (rule.flags, rule.tags, rule.private, rule.global_rule, rule.disabled) != (
        other.flags,
        other.tags,
        other.private,
        other.global_rule,
        other.disabled,
    ):
        reasons.append("rule_header")
    if _metas(rule) != _metas(other):
        reasons.append("metadata")
    if rule.required_strings != other.required_strings:
        reasons.append("required_strings")
    if len(rule.strings) != len(other.strings):
        reasons.append("string_count")
    else:
        for index, (left_string, right_string) in enumerate(zip(rule.strings, other.strings, strict=True)):
            string_reasons = _string(
                rule,
                index,
                left_string,
                right_string,
                left_programs,
                right_programs,
                allow,
                ruleset_arena(left),
                ruleset_arena(right),
            )
            reasons.extend(string_reasons)
    left_body = left_bodies.get(rule.index)
    right_body = right_bodies.get(other.index)
    if left_body is None or right_body is None:
        reasons.append("condition_boundary")
    else:
        reasons.extend(_condition(left_body, right_body, left, right, left_rules, right_rules))
    material = [reason for reason in reasons if reason != "greedy_flag" and reason not in _PROOF]
    proofs = [reason for reason in reasons if reason in _PROOF]
    if not reasons:
        status = EXACT
    elif not material and not proofs:
        status = NORMALIZED
    elif not material:
        status = RESTRICTED
    else:
        status = DISCREPANCY
    return RuleComparison(rule.namespace, rule.identifier, ordinal, status, tuple(dict.fromkeys(reasons)))


def _literal_regexp_bridge(
    left: StringRecord,
    right: StringRecord,
    left_arena: ArenaFile,
    right_arena: ArenaFile,
) -> bool:
    """A pure-literal verifier and a LITERAL-flagged payload of those bytes.

    The only allowed flag delta is STRING_FLAGS_LITERAL. A backward program,
    when present, must be the same bytes in reverse. This is the form YARA
    emits for a literal regexp that a later compiler stores as a literal.
    """
    if left.identifier != right.identifier or left.modifiers != right.modifiers:
        return False
    if (left.flags ^ right.flags) != STRING_FLAGS_LITERAL:
        return False
    if (left.chain_gap_min, left.chain_gap_max, left.internal_fragment) != (
        right.chain_gap_min,
        right.chain_gap_max,
        right.internal_fragment,
    ):
        return False
    if bool(left.payload) == bool(right.payload):
        return False
    if right.payload:
        program_side, payload, program_arena = left, right.payload, left_arena
    else:
        program_side, payload, program_arena = right, left.payload, right_arena
    refs = _cached_programs(program_arena).get(program_side.index, [])
    if len(refs) != 1:
        return False
    forward = _pure_literals(program_arena, refs[0].forward_offset)
    if forward != payload:
        return False
    if refs[0].backward_offset is None:
        return True
    return _pure_literals(program_arena, refs[0].backward_offset) == payload[::-1]


def _pure_literals(arena: ArenaFile, start: int) -> bytes | None:
    data = arena.section(RE_CODE).data
    collected = bytearray()
    offset = start
    for _ in range(10_000):
        if offset < 0 or offset >= len(data):
            return None
        spec = _OPS.get(data[offset])
        if spec is None:
            return None
        name, width = spec
        operand = data[offset + 1 : offset + 1 + width]
        if name == "MATCH":
            return bytes(collected)
        if name != "LITERAL" or len(operand) != 1:
            return None
        collected.append(operand[0])
        offset += 1 + width
    return None


def _cached_programs(arena: ArenaFile) -> dict[int, list[PatternProgramReference]]:
    cached = _PROGRAMS.get(id(arena))
    if cached is None:
        cached = pattern_program_candidates(arena)
        _PROGRAMS[id(arena)] = cached
    return cached


def _string(
    rule: RuleRecord,
    index: int,
    left: StringRecord,
    right: StringRecord,
    left_programs: dict[int, tuple[str, str]],
    right_programs: dict[int, tuple[str, str]],
    allow: set[tuple[str, str, str]],
    left_arena: ArenaFile,
    right_arena: ArenaFile,
) -> list[str]:
    reasons: list[str] = []
    if left.identifier != right.identifier or left.modifiers != right.modifiers:
        reasons.append(f"string_identity:{index}")
    if _literal_regexp_bridge(left, right, left_arena, right_arena):
        reasons.append("literal_regexp")
        return reasons
    if left.payload != right.payload or left.length != right.length:
        reasons.append(f"string_payload:{index}")
    if (left.chain_gap_min, left.chain_gap_max, left.internal_fragment) != (
        right.chain_gap_min,
        right.chain_gap_max,
        right.internal_fragment,
    ):
        reasons.append(f"string_chain:{index}")
    left_hash = left_programs.get(left.index)
    right_hash = right_programs.get(right.index)
    if left_hash is None or right_hash is None:
        programs_equal = left_hash == right_hash
    else:
        programs_equal = left_hash[0] == right_hash[0]
    wildcard_equivalent = (
        left_hash is not None
        and right_hash is not None
        and left_hash[0] != right_hash[0]
        and left_hash[1] == right_hash[1]
        and bool(left.flags & STRING_FLAGS_DOT_ALL)
        and bool(right.flags & STRING_FLAGS_DOT_ALL)
    )
    if wildcard_equivalent:
        reasons.append("hex_wildcard_opcode")
        programs_equal = True
    elif not programs_equal:
        reasons.append(f"pattern_program:{index}")
    flag_delta = left.flags ^ right.flags
    if flag_delta == 0:
        return reasons
    allowed = (rule.namespace, rule.identifier, left.identifier) in allow
    if flag_delta == STRING_FLAGS_GREEDY_REGEXP and allowed and programs_equal and left.identifier == right.identifier:
        reasons.append("greedy_flag")
        return reasons
    reasons.append(f"string_flags:{index}")
    return reasons


def _condition(
    left_body: list[Instruction],
    right_body: list[Instruction],
    left: RuleSet,
    right: RuleSet,
    left_rules: dict[int, RuleRecord],
    right_rules: dict[int, RuleRecord],
) -> list[str]:
    left_norm = [_operand(item, left_body[0].offset, left, left_rules) for item in left_body]
    right_norm = [_operand(item, right_body[0].offset, right, right_rules) for item in right_body]
    if left_norm == right_norm:
        return []
    if _sort_of_sets(left_norm) == _sort_of_sets(right_norm):
        return ["of_set_order"]
    if _unsupported(left_norm) or _unsupported(right_norm):
        return ["condition_unsupported_reference"]
    return ["condition"]


def _sort_of_sets(operands: list[tuple[object, ...]]) -> list[tuple[object, ...]]:
    """Sort the string or rule arguments of each OP_OF block.

    exec.c pops every argument until the undefined sentinel and counts matches.
    The boolean result does not depend on argument order.
    """
    result = list(operands)
    for index, item in enumerate(result):
        if item[0] not in {"OP_OF", "OP_OF_PERCENT"}:
            continue
        start = next((cursor for cursor in range(index - 1, -1, -1) if result[cursor][0] == "OP_PUSH_U"), None)
        if start is None:
            continue
        result[start + 1 : index] = sorted(result[start + 1 : index], key=repr)
    return result


def _unsupported(operands: list[tuple[object, ...]]) -> bool:
    for item in operands:
        identity = item[-1]
        if isinstance(identity, tuple) and identity and identity[0] == "unsupported_ref":
            return True
    return False


def _operand(
    item: Instruction,
    origin: int,
    ruleset: RuleSet,
    rules: dict[int, RuleRecord],
) -> tuple[object, ...]:
    if item.reference is None:
        jump = None if item.jump_target is None else item.jump_target - origin
        if item.name in {"OP_MATCH_RULE", "OP_INIT_RULE", "OP_PUSH_RULE"} and item.rule_index is not None:
            owner = rules.get(item.rule_index)
            rule_identity = None if owner is None else (owner.namespace, owner.identifier)
            return (item.name, rule_identity, jump)
        return (item.name, item.immediate, jump)
    referenced = _reference(item.reference.buffer_id, item.reference.offset, ruleset, rules)
    return (item.name, referenced)


def _reference(
    buffer_id: int,
    offset: int,
    ruleset: RuleSet,
    rules: dict[int, RuleRecord],
) -> object:
    if buffer_id == SZ_POOL or buffer_id == NAMESPACES:
        return ("text", read_c_string(ruleset_arena(ruleset), _ref(buffer_id, offset), limit=MAX_CSTRING_BYTES))
    if buffer_id == RULES and offset % SIZE_RULE == 0:
        rule = rules.get(offset // SIZE_RULE)
        if rule is None:
            return ("missing_rule", offset // SIZE_RULE)
        return ("rule", rule.namespace, rule.identifier)
    if buffer_id == STRINGS and offset % SIZE_STRING == 0:
        return _string_identity(ruleset, rules, offset // SIZE_STRING)
    if buffer_id == EXTERNAL_VARIABLES:
        index = offset // 24
        if 0 <= index < len(ruleset.externals):
            external = ruleset.externals[index]
            return ("external", external.type_name, external.identifier)
        return ("missing_external", index)
    if buffer_id == RE_CODE:
        return _re_object(ruleset, offset)
    return ("unsupported_ref", buffer_id, offset)


def _re_object(ruleset: RuleSet, offset: int) -> object:
    """Identity of a packed RE written by yr_re_compile: uint32 flags, then code.

    The relocation offset is the object, not a semantic address. Two condition
    regexes match when the flags and reachable verifier instructions match.
    """
    data = ruleset_arena(ruleset).section(RE_CODE).data
    if offset < 0 or offset + 4 > len(data):
        return ("unsupported_ref", RE_CODE, offset)
    flags = struct.unpack_from("<I", data, offset)[0]
    start = offset + 4
    if start >= len(data) or data[start] not in _OPS:
        return ("unsupported_ref", RE_CODE, offset)
    return ("re", flags, _graph_text(ruleset_arena(ruleset), start, rewrite_masked_zero=False))


def _string_identity(ruleset: RuleSet, rules: dict[int, RuleRecord], index: int) -> object:
    if index < 0 or index >= len(ruleset.strings):
        return ("missing_string", index)
    string = ruleset.strings[index]
    owner = rules.get(string.rule_index)
    ordinal = 0
    if owner is not None:
        for item in owner.strings:
            if item.index == string.index:
                break
            if item.identifier == string.identifier:
                ordinal += 1
    owner_name = None if owner is None else (owner.namespace, owner.identifier)
    return ("string", owner_name, string.identifier, ordinal)


def ruleset_arena(ruleset: RuleSet) -> ArenaFile:
    arena = _ARENAS.get(id(ruleset))
    if arena is None:
        raise RuntimeError("ruleset has no arena attachment")
    return arena


def _ref(buffer_id: int, offset: int) -> ArenaRef:
    return ArenaRef(buffer_id, offset)


def _bodies(instructions: list[Instruction]) -> dict[int, list[Instruction] | None]:
    found: dict[int, list[Instruction] | None] = {}
    cursor = 0
    while cursor < len(instructions):
        item = instructions[cursor]
        if item.name != "OP_INIT_RULE" or item.rule_index is None:
            cursor += 1
            continue
        end = None
        for index in range(cursor + 1, len(instructions)):
            if instructions[index].name == "OP_MATCH_RULE":
                end = index
                break
            if instructions[index].name == "OP_INIT_RULE":
                break
        if end is None:
            found[item.rule_index] = None
            cursor += 1
            continue
        found[item.rule_index] = instructions[cursor : end + 1]
        cursor = end + 1
    return found


def _program_hashes(arena: ArenaFile) -> dict[int, tuple[str, str]]:
    hashes: dict[int, tuple[str, str]] = {}
    for index, refs in _cached_programs(arena).items():
        raw_parts: list[str] = []
        normalized_parts: list[str] = []
        for ref in refs:
            raw_parts.append(_graph_text(arena, ref.forward_offset, rewrite_masked_zero=False))
            normalized_parts.append(_graph_text(arena, ref.forward_offset, rewrite_masked_zero=True))
            if ref.backward_offset is not None:
                raw_parts.append(_graph_text(arena, ref.backward_offset, rewrite_masked_zero=False))
                normalized_parts.append(_graph_text(arena, ref.backward_offset, rewrite_masked_zero=True))
        raw = hashlib.sha256("\n".join(raw_parts).encode()).hexdigest()
        normalized = hashlib.sha256("\n".join(normalized_parts).encode()).hexdigest()
        hashes[index] = (raw, normalized)
    return hashes


def _graph_text(arena: ArenaFile, start: int, *, rewrite_masked_zero: bool) -> str:
    data = arena.section(RE_CODE).data
    seen: dict[int, str] = {}
    stack = [start]
    while stack:
        offset = stack.pop()
        if offset in seen or offset < 0 or offset >= len(data):
            continue
        opcode = data[offset]
        spec = _OPS.get(opcode)
        if spec is None:
            seen[offset] = f"unknown:{opcode:02x}"
            continue
        name, width = spec
        operand = data[offset + 1 : offset + 1 + width]
        nxt = offset + 1 + width
        if rewrite_masked_zero and name == "MASKED_LITERAL" and operand == b"\x00\x00":
            seen[offset] = "ANY:"
        else:
            seen[offset] = f"{name}:{operand.hex()}"
        if name == "MATCH":
            continue
        if name == "JUMP":
            stack.append(offset + struct.unpack("<h", operand)[0])
            continue
        if name.startswith("SPLIT"):
            stack.append(nxt)
            stack.append(offset + struct.unpack("<h", operand[1:])[0])
            continue
        if name.startswith("REPEAT_START") or name.startswith("REPEAT_END"):
            stack.append(nxt)
            stack.append(offset + struct.unpack("<i", operand[4:8])[0])
            continue
        stack.append(nxt)
    return "|".join(seen[key] for key in sorted(seen))


def _metas(rule: RuleRecord) -> tuple[tuple[object, ...], ...]:
    return tuple(
        (item.identifier, item.type_name, item.integer, item.boolean, item.text) for item in rule.metas
    )


def _group(ruleset: RuleSet) -> dict[tuple[str, str], list[RuleRecord]]:
    grouped: dict[tuple[str, str], list[RuleRecord]] = {}
    for rule in ruleset.rules:
        grouped.setdefault((rule.namespace, rule.identifier), []).append(rule)
    return grouped


def _by_index(ruleset: RuleSet) -> dict[int, RuleRecord]:
    return {rule.index: rule for rule in ruleset.rules}


def attach_arena(ruleset: RuleSet, arena: ArenaFile) -> RuleSet:
    _ARENAS[id(ruleset)] = arena
    return ruleset
