"""Decode rule, string, metadata, and namespace records from a compiler arena."""

from __future__ import annotations

import struct
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from yaradec.binary.format import (
    EXTERNAL_TYPE_NULL,
    EXTERNAL_VARIABLES,
    META_FLAGS_LAST_IN_RULE,
    META_TYPE_BOOLEAN,
    META_TYPE_INTEGER,
    META_TYPE_STRING,
    METAS,
    NAMESPACES,
    RULE_FLAGS_DISABLED,
    RULE_FLAGS_GLOBAL,
    RULE_FLAGS_NULL,
    RULE_FLAGS_PRIVATE,
    RULES,
    SIZE_EXTERNAL,
    SIZE_META,
    SIZE_NAMESPACE,
    SIZE_RULE,
    SIZE_STRING,
    SIZE_SUMMARY,
    STRING_FLAGS_ASCII,
    STRING_FLAGS_BASE64,
    STRING_FLAGS_BASE64_WIDE,
    STRING_FLAGS_CHAIN_PART,
    STRING_FLAGS_CHAIN_TAIL,
    STRING_FLAGS_FULL_WORD,
    STRING_FLAGS_HEXADECIMAL,
    STRING_FLAGS_LAST_IN_RULE,
    STRING_FLAGS_LITERAL,
    STRING_FLAGS_NO_CASE,
    STRING_FLAGS_PRIVATE,
    STRING_FLAGS_REGEXP,
    STRING_FLAGS_WIDE,
    STRING_FLAGS_XOR,
    STRINGS,
    SUMMARY,
)
from yaradec.binary.parser import ArenaFile, ArenaRef, read_c_string, read_ref
from yaradec.errors import DecodeError, FormatError, UnsupportedConstruct
from yaradec.limits import MAX_CSTRING_BYTES, MAX_PATTERN_BYTES

_UNSUPPORTED_STRING_FLAGS = (
    (STRING_FLAGS_REGEXP, "regular expression"),
    (STRING_FLAGS_HEXADECIMAL, "hex pattern"),
    (STRING_FLAGS_XOR, "xor modifier"),
    (STRING_FLAGS_BASE64, "base64 modifier"),
    (STRING_FLAGS_BASE64_WIDE, "base64wide modifier"),
    (STRING_FLAGS_CHAIN_PART, "chained hex fragment"),
    (STRING_FLAGS_CHAIN_TAIL, "chained hex fragment"),
)


@dataclass
class MetaRecord:
    identifier: str
    type_name: str
    integer: int | None = None
    text: str | None = None
    boolean: bool | None = None
    last_in_rule: bool = False


@dataclass
class StringRecord:
    index: int
    identifier: str
    rule_index: int
    flags: int
    length: int
    payload: bytes
    modifiers: list[str] = field(default_factory=list)
    supported: bool = True
    unsupported_reason: str | None = None
    last_in_rule: bool = False
    source_pattern: str | None = None
    pattern_instructions: list[dict[str, object]] = field(default_factory=list)
    pattern_graphs: list[dict[str, object]] = field(default_factory=list)
    pattern_ir: dict[str, object] | None = None
    base64_ir: dict[str, object] | None = None
    chained_to_index: int | None = None
    chain_gap_min: int = 0
    chain_gap_max: int = 0
    internal_fragment: bool = False


@dataclass
class RuleRecord:
    index: int
    identifier: str
    flags: int
    private: bool
    global_rule: bool
    disabled: bool
    namespace: str
    tags: list[str]
    metas: list[MetaRecord]
    strings: list[StringRecord]
    required_strings: int
    num_atoms: int


@dataclass
class ExternalRecord:
    type_name: str
    identifier: str


@dataclass
class Summary:
    num_rules: int
    num_strings: int
    num_namespaces: int


@dataclass
class RuleSet:
    summary: Summary
    namespaces: list[str]
    rules: list[RuleRecord]
    strings: list[StringRecord]
    externals: list[ExternalRecord]


def decode_ruleset(
    arena: ArenaFile, *, retain_pattern_evidence: bool = True
) -> RuleSet:
    summary = _decode_summary(arena)
    namespaces = _decode_namespaces(arena, summary.num_namespaces)
    strings = _decode_strings(arena, retain_pattern_evidence=retain_pattern_evidence)
    metas = _decode_metas(arena)
    externals = _decode_externals(arena)
    rules = _decode_rules(arena, summary.num_rules, namespaces, strings, metas)
    return RuleSet(
        summary=summary,
        namespaces=namespaces,
        rules=rules,
        strings=strings,
        externals=externals,
    )


def _decode_summary(arena: ArenaFile) -> Summary:
    blob = arena.section(SUMMARY).data
    if len(blob) < SIZE_SUMMARY:
        raise FormatError(f"summary section is {len(blob)} bytes; expected at least {SIZE_SUMMARY}")
    num_rules, num_strings, num_namespaces = struct.unpack_from("<III", blob, 0)
    return Summary(num_rules, num_strings, num_namespaces)


def _decode_namespaces(arena: ArenaFile, expected: int) -> list[str]:
    blob = arena.section(NAMESPACES).data
    if len(blob) % SIZE_NAMESPACE != 0:
        raise FormatError("namespace section size is not a multiple of 16")
    count = len(blob) // SIZE_NAMESPACE
    if count != expected:
        raise FormatError(f"namespace count {count} does not match summary {expected}")
    names: list[str] = []
    for index in range(count):
        ref = read_ref(blob, index * SIZE_NAMESPACE)
        names.append(read_c_string(arena, ref, limit=MAX_CSTRING_BYTES))
    return names


def _decode_strings(
    arena: ArenaFile, *, retain_pattern_evidence: bool = True
) -> list[StringRecord]:
    blob = arena.section(STRINGS).data
    if len(blob) % SIZE_STRING != 0:
        raise FormatError("string section size is not a multiple of 56")
    records: list[StringRecord] = []
    for index in range(len(blob) // SIZE_STRING):
        base = index * SIZE_STRING
        # flags u32, idx u32, fixed_offset i64, rule_idx u32, length i32,
        # string ref, chained_to ref, gap pair, identifier ref.
        flags, idx = struct.unpack_from("<II", blob, base)
        rule_idx, length = struct.unpack_from("<Ii", blob, base + 16)
        string_ref = read_ref(blob, base + 24)
        chained_ref = read_ref(blob, base + 32)
        chain_gap_min, chain_gap_max = struct.unpack_from("<ii", blob, base + 40)
        identifier_ref = read_ref(blob, base + 48)
        identifier = read_c_string(arena, identifier_ref, limit=MAX_CSTRING_BYTES)
        if length < 0 or length > MAX_PATTERN_BYTES:
            raise FormatError(f"string {identifier!r} has invalid length {length}")
        payload = b""
        if not string_ref.is_null:
            payload = _read_exact(arena, string_ref, length)
        supported, reason = _string_support(flags, chained_ref, length, payload)
        chained_to_index = None
        if not chained_ref.is_null:
            if chained_ref.buffer_id != STRINGS or chained_ref.offset % SIZE_STRING:
                raise FormatError(f"string {identifier!r} has an invalid chain reference")
            chained_to_index = chained_ref.offset // SIZE_STRING
        records.append(
            StringRecord(
                index=idx,
                identifier=identifier,
                rule_index=rule_idx,
                flags=flags,
                length=length,
                payload=payload,
                modifiers=_literal_modifiers(flags),
                supported=supported,
                unsupported_reason=reason,
                last_in_rule=bool(flags & STRING_FLAGS_LAST_IN_RULE),
                chained_to_index=chained_to_index,
                chain_gap_min=chain_gap_min,
                chain_gap_max=chain_gap_max,
            )
        )
    _recover_string_patterns(
        arena, records, retain_pattern_evidence=retain_pattern_evidence
    )
    _recover_base64_ir(arena, records)
    _recover_xor_strings(arena, records)
    _recover_string_chains(records)
    return records


def _recover_base64_ir(arena: ArenaFile, records: list[StringRecord]) -> None:
    from yaradec.patterns.atoms import atoms_for_strings
    from yaradec.patterns.base64 import (
        recover_base64_ambiguity_ir,
        synthesize_canonical_base64,
    )
    from yaradec.patterns.decoder import pattern_program_candidates

    selected = {
        record.index
        for record in records
        if record.flags & (STRING_FLAGS_BASE64 | STRING_FLAGS_BASE64_WIDE)
    }
    atoms = atoms_for_strings(arena, selected)
    references = pattern_program_candidates(arena)
    for record in records:
        if record.index not in selected:
            continue
        ambiguity = recover_base64_ambiguity_ir(
            arena,
            string_index=record.index,
            pattern_identifier=record.identifier,
            compiled_string_flags=record.flags,
            source_character_modes=tuple(
                mode
                for flag, mode in (
                    (STRING_FLAGS_ASCII, "ascii"),
                    (STRING_FLAGS_WIDE, "wide"),
                )
                if record.flags & flag
            ),
            wide=bool(record.flags & STRING_FLAGS_BASE64_WIDE),
            atoms=atoms.get(record.index, []),
            references=references.get(record.index, []),
        )
        synthesis = synthesize_canonical_base64(ambiguity)
        record.base64_ir = {
            **ambiguity.to_dict(),
            "inverse_solver_status": synthesis.status.value,
            "inverse_solver_reason": synthesis.reason,
            "extracted_verifier_fragments_hex": [
                item.hex() for item in synthesis.extracted_fragments
            ],
            "constraint_reports": list(synthesis.group_reports),
            "canonical_plaintext_hex": (
                None if synthesis.plaintext is None else synthesis.plaintext.hex()
            ),
            "acceptance_policy": (
                "candidate is unverified until exact compilation, normalized structural "
                "identity, and exact-runtime gates all pass"
            ),
        }
        if synthesis.plaintext is None:
            continue
        record.payload = synthesis.plaintext
        record.length = len(synthesis.plaintext)
        if record.flags & STRING_FLAGS_BASE64:
            record.modifiers.append("base64")
        if record.flags & STRING_FLAGS_BASE64_WIDE:
            record.modifiers.append("base64wide")
        record.supported = True
        record.unsupported_reason = None


def _recover_string_patterns(
    arena: ArenaFile,
    records: list[StringRecord],
    *,
    retain_pattern_evidence: bool,
) -> None:
    from yaradec.patterns.decoder import (
        pattern_program_refs,
        recover_referenced_pattern,
        render_literal_pattern,
    )

    refs = pattern_program_refs(arena)
    for record in records:
        if not (record.flags & (STRING_FLAGS_HEXADECIMAL | STRING_FLAGS_REGEXP)):
            continue
        kind = "hex" if record.flags & STRING_FLAGS_HEXADECIMAL else "regex"
        try:
            if record.payload:
                source = render_literal_pattern(record.payload, kind=kind)
                instructions: list[dict[str, object]] = []
            else:
                offsets = refs.get(record.index)
                if offsets is None:
                    continue
                source, program, graphs, pattern_ir = recover_referenced_pattern(
                    arena,
                    *offsets,
                    kind=kind,
                    flags=record.flags,
                    fragment_index=record.index,
                    include_evidence=retain_pattern_evidence,
                )
                instructions = (
                    [item.to_dict() for item in program]
                    if retain_pattern_evidence
                    else []
                )
        except DecodeError as exc:
            record.unsupported_reason = f"compiled {kind} program decode failed: {exc}"
            continue
        except UnsupportedConstruct as exc:
            record.unsupported_reason = (
                f"compiled {kind} program outside verified subset: {exc}"
            )
            continue
        record.source_pattern = source
        if retain_pattern_evidence:
            record.pattern_instructions = instructions
        if not record.payload:
            if retain_pattern_evidence:
                record.pattern_graphs = graphs
            record.pattern_ir = pattern_ir
        record.supported = True
        record.unsupported_reason = None


def _recover_string_chains(records: list[StringRecord]) -> None:
    by_index = {record.index: record for record in records}
    for tail in records:
        if not (tail.flags & STRING_FLAGS_CHAIN_TAIL):
            continue
        chain = [tail]
        cursor = tail
        seen = {tail.index}
        while cursor.chained_to_index is not None:
            previous = by_index.get(cursor.chained_to_index)
            if previous is None or previous.index in seen:
                chain = []
                break
            chain.append(previous)
            seen.add(previous.index)
            cursor = previous
        chain.reverse()
        if len(chain) < 2:
            continue
        head = chain[0]
        if any(
            item.rule_index != head.rule_index
            or item.identifier != head.identifier
            or not item.flags & STRING_FLAGS_HEXADECIMAL
            or _hex_fragment_body(item) is None
            for item in chain
        ):
            continue
        head_body = _hex_fragment_body(head)
        if head_body is None:
            continue
        pieces = [head_body]
        for fragment in chain[1:]:
            minimum = fragment.chain_gap_min
            maximum = fragment.chain_gap_max
            if not 0 <= minimum <= maximum <= 0x7FFFFFFF:
                pieces = []
                break
            if minimum == maximum:
                gap = f"[{minimum}]"
            elif maximum == 0x7FFFFFFF:
                gap = "[-]" if minimum == 0 else f"[{minimum}-]"
            else:
                gap = f"[{minimum}-{maximum}]"
            fragment_body = _hex_fragment_body(fragment)
            if fragment_body is None:
                pieces = []
                break
            pieces.extend([gap, fragment_body])
        if not pieces:
            continue
        head.source_pattern = "{ " + " ".join(pieces) + " }"
        for fragment in chain:
            fragment.supported = True
            fragment.unsupported_reason = None
            fragment.internal_fragment = fragment is not head


def _hex_fragment_body(record: StringRecord) -> str | None:
    if record.payload:
        return " ".join(f"{byte:02X}" for byte in record.payload)
    source = record.source_pattern
    if source is None or not source.startswith("{ ") or not source.endswith(" }"):
        return None
    body = source[2:-2].strip()
    return body or None


def _recover_xor_strings(arena: ArenaFile, records: list[StringRecord]) -> None:
    from yaradec.patterns.atoms import atoms_for_strings

    selected = [
        record for record in records if record.flags & STRING_FLAGS_XOR and record.payload
    ]
    if not selected:
        return
    try:
        # One trie walk for every xor string. A walk per string repeats the
        # same Aho-Corasick traversal on large compiled rulesets.
        atoms = atoms_for_strings(arena, {record.index for record in selected})
    except (DecodeError, UnsupportedConstruct) as exc:
        for record in selected:
            record.unsupported_reason = f"xor range inversion failed: {exc}"
        return
    for record in selected:
        try:
            modifier = _infer_xor_modifier(record, atoms.get(record.index, []))
        except (DecodeError, UnsupportedConstruct) as exc:
            record.unsupported_reason = f"xor range inversion failed: {exc}"
            continue
        record.modifiers.append(modifier)
        record.supported = True
        record.unsupported_reason = None


def _infer_xor_modifier(record: StringRecord, atoms: Sequence[object]) -> str:
    from yaradec.patterns.atoms import ObservedAtom

    variants = []
    if record.flags & STRING_FLAGS_ASCII:
        variants.append(record.payload)
    if record.flags & STRING_FLAGS_WIDE:
        variants.append(b"".join(bytes((value, 0)) for value in record.payload))
    if not variants:
        raise UnsupportedConstruct("xor string has neither ASCII nor wide representation")
    keys: set[int] = set()
    pool_indices: set[int] = set()
    explained_indices: set[int] = set()
    for value in atoms:
        if not isinstance(value, ObservedAtom):
            raise TypeError("xor atom must be ObservedAtom")
        pool_indices.add(value.pool_index)
        for variant in variants:
            start = value.backtrack - len(value.data)
            if start < 0 or value.backtrack > len(variant):
                continue
            plain = variant[start : value.backtrack]
            if len(plain) != len(value.data) or not plain:
                continue
            candidate = plain[0] ^ value.data[0]
            if all((left ^ right) == candidate for left, right in zip(plain, value.data)):
                keys.add(candidate)
                explained_indices.add(value.pool_index)
    if not pool_indices or explained_indices != pool_indices:
        raise UnsupportedConstruct("not every XOR atom is explained by retained plaintext")
    ordered = sorted(keys)
    if not ordered or ordered != list(range(ordered[0], ordered[-1] + 1)):
        raise UnsupportedConstruct("observed XOR keys do not form one contiguous range")
    if ordered == list(range(256)):
        return "xor"
    if len(ordered) == 1:
        return f"xor({ordered[0]})"
    return f"xor({ordered[0]}-{ordered[-1]})"


def _decode_metas(arena: ArenaFile) -> list[MetaRecord]:
    blob = arena.section(METAS).data
    if len(blob) % SIZE_META != 0:
        raise FormatError("meta section size is not a multiple of 32")
    records: list[MetaRecord] = []
    for index in range(len(blob) // SIZE_META):
        base = index * SIZE_META
        identifier_ref = read_ref(blob, base)
        string_ref = read_ref(blob, base + 8)
        integer, meta_type, flags = struct.unpack_from("<qii", blob, base + 16)
        identifier = read_c_string(arena, identifier_ref, limit=MAX_CSTRING_BYTES)
        record = MetaRecord(
            identifier=identifier,
            type_name=_meta_type_name(meta_type),
            last_in_rule=bool(flags & META_FLAGS_LAST_IN_RULE),
        )
        if meta_type == META_TYPE_STRING:
            record.text = read_c_string(arena, string_ref, limit=MAX_CSTRING_BYTES)
        elif meta_type == META_TYPE_BOOLEAN:
            record.boolean = integer != 0
        elif meta_type == META_TYPE_INTEGER:
            record.integer = integer
        else:
            raise FormatError(f"unknown meta type {meta_type} on {identifier!r}")
        records.append(record)
    return records


def _decode_externals(arena: ArenaFile) -> list[ExternalRecord]:
    blob = arena.section(EXTERNAL_VARIABLES).data
    if len(blob) % SIZE_EXTERNAL != 0:
        raise FormatError("external-variable section size is not a multiple of 24")
    records: list[ExternalRecord] = []
    type_names = {
        1: "float",
        2: "integer",
        3: "boolean",
        4: "string",
        5: "malloc_string",
    }
    for index in range(len(blob) // SIZE_EXTERNAL):
        base = index * SIZE_EXTERNAL
        (type_code,) = struct.unpack_from("<i", blob, base)
        if type_code == EXTERNAL_TYPE_NULL:
            break
        identifier_ref = read_ref(blob, base + 16)
        identifier = read_c_string(arena, identifier_ref, limit=MAX_CSTRING_BYTES)
        records.append(
            ExternalRecord(type_names.get(type_code, f"type_{type_code}"), identifier)
        )
    return records


def _decode_rules(
    arena: ArenaFile,
    expected: int,
    namespaces: list[str],
    strings: list[StringRecord],
    metas: list[MetaRecord],
) -> list[RuleRecord]:
    blob = arena.section(RULES).data
    if len(blob) % SIZE_RULE != 0:
        raise FormatError("rule section size is not a multiple of 56")
    available = len(blob) // SIZE_RULE
    if available < expected:
        raise FormatError(f"rule section has {available} records; summary says {expected}")
    rules: list[RuleRecord] = []
    for index in range(available):
        base = index * SIZE_RULE
        flags, num_atoms, required, _unused = struct.unpack_from("<iiII", blob, base)
        if flags & RULE_FLAGS_NULL:
            break
        identifier = read_c_string(arena, read_ref(blob, base + 16), limit=MAX_CSTRING_BYTES)
        tags = _read_tags(arena, read_ref(blob, base + 24))
        meta_ref = read_ref(blob, base + 32)
        string_ref = read_ref(blob, base + 40)
        namespace = _namespace_name(arena, read_ref(blob, base + 48), namespaces)
        rules.append(
            RuleRecord(
                index=index,
                identifier=identifier,
                flags=flags,
                private=bool(flags & RULE_FLAGS_PRIVATE),
                global_rule=bool(flags & RULE_FLAGS_GLOBAL),
                disabled=bool(flags & RULE_FLAGS_DISABLED),
                namespace=namespace,
                tags=tags,
                metas=_slice_until_last(metas, meta_ref, SIZE_META, METAS),
                strings=_slice_until_last(strings, string_ref, SIZE_STRING, STRINGS),
                required_strings=required,
                num_atoms=num_atoms,
            )
        )
    if len(rules) != expected:
        raise FormatError(f"decoded {len(rules)} rules; summary says {expected}")
    return rules


def _slice_until_last(
    records: list[Any],
    ref: ArenaRef,
    stride: int,
    buffer_id: int,
) -> list[Any]:
    if ref.is_null:
        return []
    if ref.buffer_id != buffer_id or ref.offset % stride != 0:
        raise FormatError(f"structure reference {ref.buffer_id}:{ref.offset} is not record-aligned")
    start = ref.offset // stride
    if start > len(records):
        raise FormatError("structure reference starts past the end of the table")
    chosen: list[Any] = []
    for record in records[start:]:
        chosen.append(record)
        if getattr(record, "last_in_rule"):
            break
    else:
        if chosen:
            raise FormatError("record list is missing LAST_IN_RULE")
    return chosen


def _namespace_name(arena: ArenaFile, ref: ArenaRef, namespaces: list[str]) -> str:
    if ref.is_null:
        raise FormatError("rule is missing a namespace reference")
    if ref.buffer_id != NAMESPACES or ref.offset % SIZE_NAMESPACE != 0:
        raise FormatError("rule namespace reference is not a namespace record")
    index = ref.offset // SIZE_NAMESPACE
    if index >= len(namespaces):
        raise FormatError("rule namespace reference is out of range")
    # Touch the section so a truncated namespace record fails here too.
    if ref.offset + SIZE_NAMESPACE > len(arena.section(NAMESPACES).data):
        raise FormatError("rule namespace reference is outside the namespace section")
    return namespaces[index]


def _read_tags(arena: ArenaFile, ref: ArenaRef) -> list[str]:
    if ref.is_null:
        return []
    if ref.buffer_id >= len(arena.sections):
        raise FormatError("tag reference buffer is out of range")
    blob = arena.sections[ref.buffer_id].data
    if ref.offset > len(blob):
        raise FormatError("tag reference is outside its section")
    tags: list[str] = []
    cursor = ref.offset
    while True:
        end = blob.find(b"\x00", cursor)
        if end < 0:
            raise FormatError("unterminated tag string")
        if end == cursor:
            return tags
        raw = blob[cursor:end]
        if len(raw) > MAX_CSTRING_BYTES:
            raise FormatError("tag is too long")
        tags.append(raw.decode("utf-8", errors="surrogateescape"))
        cursor = end + 1


def _read_exact(arena: ArenaFile, ref: ArenaRef, length: int) -> bytes:
    if ref.buffer_id >= len(arena.sections):
        raise FormatError("pattern reference buffer is out of range")
    blob = arena.sections[ref.buffer_id].data
    if ref.offset > len(blob) or length > len(blob) - ref.offset:
        raise FormatError("pattern bytes extend outside their section")
    return blob[ref.offset : ref.offset + length]


def _string_support(
    flags: int,
    chained_ref: ArenaRef,
    length: int,
    payload: bytes,
) -> tuple[bool, str | None]:
    if not chained_ref.is_null:
        return False, "string is chained to another fragment"
    for flag, reason in _UNSUPPORTED_STRING_FLAGS:
        if flags & flag:
            return False, reason
    if not (flags & STRING_FLAGS_LITERAL):
        return False, "string is not a plain literal"
    if len(payload) != length:
        return False, "pattern byte length does not match the string record"
    return True, None


def _literal_modifiers(flags: int) -> list[str]:
    modifiers: list[str] = []
    if flags & STRING_FLAGS_ASCII:
        modifiers.append("ascii")
    if flags & STRING_FLAGS_WIDE:
        modifiers.append("wide")
    if flags & STRING_FLAGS_NO_CASE:
        modifiers.append("nocase")
    if flags & STRING_FLAGS_FULL_WORD:
        modifiers.append("fullword")
    if flags & STRING_FLAGS_PRIVATE:
        modifiers.append("private")
    return modifiers


def _meta_type_name(meta_type: int) -> str:
    return {
        META_TYPE_INTEGER: "integer",
        META_TYPE_STRING: "string",
        META_TYPE_BOOLEAN: "boolean",
    }.get(meta_type, f"type_{meta_type}")
