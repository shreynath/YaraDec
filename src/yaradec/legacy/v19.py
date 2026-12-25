"""Bounded, opt-in YARA 4.2.0/v19 recovery, separate from the v21 parser.

Shared record readers are used only for layouts identical in the pinned headers:
namespace=16, string=56, metadata=32, external=24, AC match=40. Rules and the
opcode table are dedicated. Loops, zero quantifiers, and newer RE instructions
fail closed. Rendering is a candidate for exact 4.2.0 validation, never a claim
about a publisher's unknown compiler or whole-artifact equivalence.
"""

from __future__ import annotations

import math
import struct
from dataclasses import replace

from yaradec.analysis.control_flow import build_cfg
from yaradec.analysis.expressions import Expr
from yaradec.analysis.symbolic import recover_conditions
from yaradec.binary.format import SECTION_NAMES
from yaradec.binary.parser import (
    ArenaFile,
    Section,
    _decode_relocations,
    read_c_string,
    read_ref,
)
from yaradec.binary.structures import (
    RuleRecord,
    RuleSet,
    _decode_externals,
    _decode_metas,
    _decode_namespaces,
    _decode_strings,
    _decode_summary,
    _namespace_name,
    _read_tags,
    _slice_until_last,
)
from yaradec.disassembler.decoder import Instruction, _check_targets, _decode_one
from yaradec.errors import DecodeError, FormatError, ResourceLimit, UnsupportedConstruct
from yaradec.legacy.opcodes_v19 import OPCODES
from yaradec.pipeline import Recovery, RuleOutcome, _outcome
from yaradec.reconstruction.source import render_rules

MAX_BYTES = 64 * 1024**2
MAX_RELOCS = 2_000_000
MAX_INSTRUCTIONS = 4_000_000


class LegacyRecovery(Recovery):
    """Namespaces must be retained as separate compiler inputs."""

    def source(self) -> str:
        if self.ruleset.namespaces != ["default"]:
            raise UnsupportedConstruct("v19 recovery requires a namespace source bundle")
        return super().source()

    def source_bundle(self) -> dict[str, str]:
        prefix = render_rules(self.conditions.imports, [])
        return {
            namespace: prefix
            + "\n".join(
                item.source
                for item in self.outcomes
                if item.rule.namespace == namespace and item.supported and item.source is not None
            )
            + "\n"
            for namespace in self.ruleset.namespaces
        }

    def external_defaults(self) -> list[dict[str, object]]:
        """Preserve serialized types and values without inventing scanner overrides."""
        blob = self.arena.section(4).data
        result: list[dict[str, object]] = []
        for base in range(0, len(blob), 24):
            kind = struct.unpack_from("<i", blob, base)[0]
            if kind == 0:
                break
            row: dict[str, object] = {
                "name": read_c_string(self.arena, read_ref(blob, base + 16), limit=1024 * 1024),
                "type": {1: "float", 2: "integer", 3: "boolean", 4: "string"}[kind],
                "raw_value_hex": blob[base + 8 : base + 16].hex(),
                "defined": struct.unpack_from("<Q", blob, base + 8)[0] != 0xFFFABADAFABADAFF,
            }
            if not row["defined"]:
                row["value"] = None
                result.append(row)
                continue
            if kind == 4:
                value = read_c_string(self.arena, read_ref(blob, base + 8), limit=1024 * 1024)
                row["bytes_hex"] = value.encode("utf-8", errors="surrogateescape").hex()
            elif kind == 1:
                floating = struct.unpack_from("<d", blob, base + 8)[0]
                row["value"] = floating if math.isfinite(floating) else None
            else:
                integer = struct.unpack_from("<q", blob, base + 8)[0]
                row["value"] = bool(integer) if kind == 3 else integer
            result.append(row)
        return result


def detect(data: bytes) -> bool:
    """Recognize the version only; recognition is not validation."""
    return len(data) >= 5 and data[:5] == b"YARA\x13"


def parse(data: bytes) -> ArenaFile:
    if len(data) > MAX_BYTES:
        raise ResourceLimit("v19 input exceeds 64 MiB")
    if len(data) < 150 or data[:6] != b"YARA\x13\x0c":
        raise FormatError("v19 requires a full header and twelve sections")
    sections = []
    cursor = 150
    for index in range(12):
        offset, size = struct.unpack_from("<QI", data, 6 + 12 * index)
        if offset != cursor or size > len(data) - offset:
            raise FormatError("v19 section bounds or contiguous layout invalid")
        sections.append(
            Section(index, SECTION_NAMES[index], offset, size, data[offset : offset + size])
        )
        cursor += size
    tail = data[cursor:]
    if len(tail) % 8:
        raise FormatError("v19 truncated relocation tail")
    if len(tail) // 8 > MAX_RELOCS:
        raise ResourceLimit("v19 relocation bound exceeded")
    relocations = _decode_relocations(
        tail, cursor, len(tail) // 8, 12, sections, on_progress=None, should_cancel=None
    )
    if relocations.has_duplicate_sites():
        raise FormatError("v19 duplicate relocation site")
    arena = ArenaFile(19, sections, relocations, data)
    if len(sections[11].data) != 12:
        raise FormatError("v19 summary must be twelve bytes")
    summary = _decode_summary(arena)
    sizes = {
        0: summary.num_namespaces * 16,
        1: (summary.num_rules + 1) * 48,
        3: summary.num_strings * 56,
    }
    for index, size in sizes.items():
        if sections[index].size != size:
            raise FormatError("v19 record count disagrees with summary")
    for index, stride, fields in (
        (0, 16, (0,)),
        (1, 48, (8, 16, 24, 32, 40)),
        (2, 32, (0, 8)),
        (3, 56, (24, 32, 48)),
        (4, 24, (16,)),
    ):
        blob = sections[index].data
        if len(blob) % stride:
            raise FormatError("v19 record alignment invalid")
        # Null pointers need not be relocated. Every nonnull pointer must be.
        count = summary.num_rules if index == 1 else len(blob) // stride
        for base in range(0, count * stride, stride):
            if index == 4 and struct.unpack_from("<i", blob, base)[0] == 0:
                if base + stride != len(blob):
                    raise FormatError("v19 external sentinel must be last")
                continue
            for field in fields:
                if index == 2 and field == 8 and struct.unpack_from("<i", blob, base + 24)[0] != 2:
                    continue
                ref = read_ref(blob, base + field)
                if not ref.is_null and base + field not in arena.reloc_sites(index):
                    raise FormatError("v19 nonnull pointer lacks relocation")
    if struct.unpack_from("<I", sections[1].data, summary.num_rules * 48)[0] != 4:
        raise FormatError("v19 rule sentinel invalid")
    externals = sections[4].data
    if not externals or struct.unpack_from("<i", externals, len(externals) - 24)[0] != 0:
        raise FormatError("v19 external sentinel missing")
    for base in range(0, len(externals) - 24, 24):
        kind = struct.unpack_from("<i", externals, base)[0]
        if kind not in (1, 2, 3, 4):
            raise FormatError("v19 unsupported serialized external type")
        if kind == 4 and base + 8 not in arena.reloc_sites(4):
            raise FormatError("v19 string external value lacks relocation")
    return arena


def decode(arena: ArenaFile) -> RuleSet:
    if arena.version != 19:
        raise FormatError("dedicated v19 decoder requires v19")
    summary = _decode_summary(arena)
    # Walk actual instruction boundaries; scanning for forbidden byte values
    # would incorrectly reject identical values inside literal/class operands.
    widths = {
        0xA0: 0,
        0xA2: 1,
        0xA4: 2,
        0xA5: 33,
        0xA7: 0,
        0xA8: 0,
        0xA9: 0,
        0xAA: 0,
        0xAB: 0,
        0xAC: 0,
        0xAD: 0,
        0xB0: 0,
        0xB1: 0,
        0xB2: 0,
        0xB3: 0,
        0xB4: 4,
        0xB5: 4,
        0xC0: 3,
        0xC1: 3,
        0xC2: 2,
        0xC3: 8,
        0xC4: 8,
        0xC5: 8,
        0xC6: 8,
    }
    code = arena.section(7).data
    cursor = 0
    while cursor < len(code):
        width = widths.get(code[cursor])
        if width is None or cursor + width + 1 > len(code):
            raise FormatError("v19 unknown or truncated pattern instruction")
        cursor += width + 1
    namespaces = _decode_namespaces(arena, summary.num_namespaces)
    strings = _decode_strings(arena, retain_pattern_evidence=True)
    for index, record in enumerate(strings):
        if record.index != index or record.rule_index >= summary.num_rules:
            raise FormatError("v19 string index or owner invalid")
        if record.flags & ~0x7FFFFF:
            raise FormatError("v19 unknown string flags")
        if any(i["opcode"] in (0xAE, 0xAF) for i in record.pattern_instructions):
            record.supported = False
            record.unsupported_reason = "RE negation opcode absent from pinned 4.2.0"
    metas = _decode_metas(arena)
    externals = _decode_externals(arena)
    rules = []
    blob = arena.section(1).data
    for index in range(summary.num_rules):
        base = index * 48
        flags, atoms = struct.unpack_from("<II", blob, base)
        if flags & ~0xB:
            raise FormatError("v19 invalid live rule flags")
        owned = _slice_until_last(strings, read_ref(blob, base + 32), 56, 3)
        if any(s.rule_index != index for s in owned):
            raise FormatError("v19 rule/string ownership disagrees")
        rules.append(
            RuleRecord(
                index,
                read_c_string(arena, read_ref(blob, base + 8), limit=1024 * 1024),
                flags,
                bool(flags & 1),
                bool(flags & 2),
                bool(flags & 8),
                _namespace_name(arena, read_ref(blob, base + 40), namespaces),
                _read_tags(arena, read_ref(blob, base + 16)),
                _slice_until_last(metas, read_ref(blob, base + 24), 32, 2),
                owned,
                # Field absent in v19. Sentinel -1 is never serialized or used as proof.
                -1,
                atoms,
            )
        )
    return RuleSet(summary, namespaces, rules, strings, externals)


def disassemble(arena: ArenaFile) -> list[Instruction]:
    if arena.version != 19:
        raise FormatError("dedicated v19 disassembler requires v19")
    code = arena.section(6).data
    result: list[Instruction] = []
    cursor = 0
    while cursor < len(code):
        if len(result) >= MAX_INSTRUCTIONS:
            raise ResourceLimit("v19 instruction bound exceeded")
        item = _decode_one(code, cursor, arena.reloc_sites(6), opcodes=OPCODES)
        if item.name in {"OP_IMPORT", "OP_OBJ_LOAD", "OP_OBJ_FIELD", "OP_CALL"}:
            if item.reference is None:
                raise DecodeError("v19 reference operand lacks relocation")
        result.append(item)
        cursor = item.next_offset
    _check_targets(result, len(code))
    expected = _decode_summary(arena).num_rules
    active: Instruction | None = None
    next_rule = 0
    for index, item in enumerate(result):
        if item.name == "OP_INIT_RULE":
            if active is not None or item.rule_index != next_rule or next_rule >= expected:
                raise DecodeError("v19 rule initializer order invalid")
            active = item
            next_rule += 1
        elif item.name == "OP_MATCH_RULE":
            if (
                active is None
                or item.rule_index != active.rule_index
                or active.jump_target != item.next_offset
            ):
                raise DecodeError("v19 rule terminator/initializer mismatch")
            active = None
        elif item.name == "OP_HALT":
            if active is not None or index != len(result) - 1 or next_rule != expected:
                raise DecodeError("v19 halt before complete rule sequence")
        elif item.name == "OP_PUSH_RULE":
            if item.rule_index is None or not 0 <= item.rule_index < expected:
                raise DecodeError("v19 rule reference out of bounds")
        elif active is None and item.name not in {"OP_IMPORT", "OP_NOP"}:
            raise DecodeError("v19 condition instruction outside a rule")
    if not result or result[-1].name != "OP_HALT":
        raise DecodeError("v19 program lacks final halt")
    return result


def _unsafe_expression(node: Expr) -> bool:
    # Before 4.3, 0 of means at least zero, not none. Never render as modern none.
    pending = [(node, 0)]
    while pending:
        current, depth = pending.pop()
        if depth > 128:
            return True
        if (
            current.kind in {"of", "of_in", "of_at", "of_percent"}
            and current.args
            and current.args[0].kind == "int"
            and current.args[0].value == 0
        ):
            return True
        pending.extend((arg, depth + 1) for arg in current.args)
    return False


def recover(data: bytes) -> LegacyRecovery:
    arena = parse(data)
    ruleset = decode(arena)
    instructions = disassemble(arena)
    blocks = build_cfg(instructions)
    conditions = recover_conditions(arena, ruleset, instructions)
    unsafe_rules = set()
    active = None
    for item in instructions:
        if item.name == "OP_INIT_RULE":
            active = item.rule_index
        if item.name.startswith("OP_ITER_") or item.name in {
            "OP_INCR_M",
            "OP_CLEAR_M",
            "OP_ADD_M",
            "OP_POP_M",
            "OP_PUSH_M",
            "OP_SET_M",
            "OP_SWAPUNDEF",
        }:
            unsafe_rules.add(active)
    by_index = {r.rule_index: r for r in conditions.rules}
    outcomes = []
    for rule in ruleset.rules:
        recovered = by_index.get(rule.index)
        expression = recovered.expression if recovered else None
        if rule.index in unsafe_rules or expression and _unsafe_expression(expression):
            outcomes.append(
                RuleOutcome(
                    rule,
                    expression,
                    False,
                    "legacy loop, zero quantifier, or expression depth outside verified subset",
                    None,
                )
            )
        else:
            outcome = _outcome(replace(rule, namespace="default"), recovered)
            outcomes.append(replace(outcome, rule=rule))
    return LegacyRecovery(arena, ruleset, instructions, blocks, conditions, outcomes)
