# ruff: noqa: E501
"""Classify the 16 original-only GREEDY_REGEXP flags.

The report written here contains identifiers, flag bits, automaton shape, and
match offsets and lengths. It does not contain pattern text or matched bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import tempfile
from pathlib import Path

import yara

from yaradec.binary.format import (
    RE_CODE,
    STRING_FLAGS_ASCII,
    STRING_FLAGS_GREEDY_REGEXP,
    STRING_FLAGS_REGEXP,
    STRING_FLAGS_WIDE,
)
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.limits import LARGE_ARTIFACT
from yaradec.patterns.decoder import decode_program, pattern_program_candidates

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "build/phase16/public-artifacts/objects/sha256/f4/f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
CANDIDATE = ROOT / "build/phase19_2/recompiled.yarc"
BUNDLE = ROOT / "build/phase19_2/source-bundle/namespaces"
OUT = ROOT / "build/phase19_3/greedy-inventory.json"

_CONSUME = {
    "LITERAL",
    "ANY",
    "CLASS",
    "MASKED_LITERAL",
    "NOT_LITERAL",
    "MASKED_NOT_LITERAL",
    "WORD_CHAR",
    "NON_WORD_CHAR",
    "SPACE",
    "NON_SPACE",
    "DIGIT",
    "NON_DIGIT",
}


def _load(path: Path):
    data = path.read_bytes()
    arena = parse_compiled_file(
        data,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    rules = decode_ruleset(arena, retain_pattern_evidence=False)
    return arena, rules


def _one(data: bytes, offset: int):
    opcode = data[offset]
    spec_name = decode_program.__globals__["_OPS"][opcode]
    name, width = spec_name
    operand = data[offset + 1 : offset + 1 + width]
    return name, operand, offset + 1 + width


def _graph(arena, start: int) -> list[tuple[str, bytes]]:
    data = arena.section(RE_CODE).data
    seen: dict[int, tuple[str, bytes]] = {}
    stack = [start]
    while stack:
        offset = stack.pop()
        if offset in seen or offset < 0 or offset >= len(data):
            continue
        name, operand, nxt = _one(data, offset)
        seen[offset] = (name, operand)
        if name == "MATCH":
            continue
        if name == "JUMP":
            stack.append(offset + struct.unpack("<h", operand)[0])
            continue
        if name.startswith("SPLIT"):
            rel = struct.unpack("<h", operand[1:])[0]
            stack.append(nxt)
            stack.append(offset + rel)
            continue
        if name.startswith("REPEAT_START") or name.startswith("REPEAT_END"):
            rel = struct.unpack("<i", operand[4:8])[0]
            stack.append(nxt)
            stack.append(offset + rel)
            continue
        stack.append(nxt)
    return [seen[key] for key in sorted(seen)]


def _canon(items: list[tuple[str, bytes]]) -> list[tuple[str, str]]:
    rendered = []
    for name, operand in items:
        if name.startswith("SPLIT"):
            rel = struct.unpack("<h", operand[1:])[0]
            rendered.append((name, f"rel:{rel}"))
        elif name == "JUMP":
            rendered.append((name, f"rel:{struct.unpack('<h', operand)[0]}"))
        elif name.startswith("REPEAT_"):
            rendered.append((name, operand.hex()))
        elif name in {"LITERAL", "NOT_LITERAL"}:
            rendered.append((name, "byte"))
        elif name == "CLASS":
            rendered.append((name, hashlib.sha256(operand).hexdigest()[:12]))
        else:
            rendered.append((name, operand.hex()))
    return rendered


def _lengths(arena, start: int) -> list[int] | None:
    """Return concrete match lengths, or None when the set is not a small finite set."""
    data = arena.section(RE_CODE).data
    found: set[int] = set()

    def walk(offset: int, consumed: int, fuel: int, trail: tuple[int, ...]) -> bool:
        if fuel < 0 or len(found) > 8:
            return False
        if offset in trail:
            return False
        name, operand, nxt = _one(data, offset)
        if name == "MATCH":
            found.add(consumed)
            return True
        if name == "JUMP":
            return walk(offset + struct.unpack("<h", operand)[0], consumed, fuel - 1, trail + (offset,))
        if name.startswith("SPLIT"):
            rel = struct.unpack("<h", operand[1:])[0]
            left = walk(nxt, consumed, fuel - 1, trail + (offset,))
            right = walk(offset + rel, consumed, fuel - 1, trail + (offset,))
            return left and right
        if name.startswith("REPEAT_ANY"):
            return False
        if name.startswith("REPEAT_"):
            return False
        step = 1 if name in _CONSUME else 0
        return walk(nxt, consumed + step, fuel - 1, trail + (offset,))

    complete = walk(start, 0, 48, ())
    if not complete or not found:
        return None
    return sorted(found)


def _concrete(arena, start: int, target: int) -> bytes | None:
    data = arena.section(RE_CODE).data

    def walk(offset: int, chosen: bytearray, trail: tuple[int, ...]) -> bytes | None:
        if len(trail) > 64 or offset in trail:
            return None
        name, operand, nxt = _one(data, offset)
        if name == "MATCH":
            return bytes(chosen) if len(chosen) == target else None
        if name == "JUMP":
            return walk(offset + struct.unpack("<h", operand)[0], chosen, trail + (offset,))
        if name.startswith("SPLIT"):
            rel = struct.unpack("<h", operand[1:])[0]
            for nxt_off in (nxt, offset + rel):
                found = walk(nxt_off, bytearray(chosen), trail + (offset,))
                if found is not None:
                    return found
            return None
        if name not in _CONSUME and not name.startswith("REPEAT"):
            return walk(nxt, chosen, trail + (offset,))
        if name == "LITERAL":
            chosen.append(operand[0])
        elif name == "ANY":
            chosen.append(0x41)
        elif name == "CLASS":
            bitmap = operand[:32]
            pick = next((index for index in range(256) if bitmap[index // 8] & (1 << (index % 8))), None)
            if pick is None:
                return None
            chosen.append(pick)
        elif name in {"DIGIT", "WORD_CHAR", "SPACE", "NON_SPACE", "NON_DIGIT", "NON_WORD_CHAR"}:
            chosen.append({"DIGIT": 0x31, "WORD_CHAR": 0x41, "SPACE": 0x20, "NON_SPACE": 0x41, "NON_DIGIT": 0x41, "NON_WORD_CHAR": 0x20}[name])
        else:
            return None
        return walk(nxt, chosen, trail + (offset,))

    return walk(start, bytearray(), ())


def _source_rules(directory: Path) -> dict[tuple[str, str], str]:
    found: dict[tuple[str, str], str] = {}
    for path in directory.glob("*.yar"):
        namespace = path.name.split("-", 2)[-1]
        if namespace.endswith(".yar"):
            namespace = namespace[: -len(".yar")] if False else path.name
        text = path.read_text(errors="replace")
        # The bundle filename ends in ".yar.yar" and the namespace is the original filename.
        namespace = path.name.split("-", 2)[-1]
        if namespace.endswith(".yar"):
            pass
        for match in re.finditer(r"(?m)^rule ([A-Za-z0-9_]+)\b", text):
            found[(namespace.replace(".yar.yar", ".yar") if False else _namespace_from_filename(path.name), match.group(1))] = text
            break
        # A file holds many rules. Store the whole file under the namespace.
        found_ns = _namespace_from_filename(path.name)
        found[(found_ns, "*")] = text
    return found


def _namespace_from_filename(name: str) -> str:
    # 00082-b0fa3edc3660-bartblaze-Prometei.yar.yar -> bartblaze-Prometei.yar
    parts = name.split("-", 2)
    tail = parts[2] if len(parts) == 3 else name
    if tail.endswith(".yar"):
        tail = tail[: -len(".yar")]
    return tail


def _rule_text(file_text: str, identifier: str) -> str | None:
    match = re.search(rf"(?m)^rule {re.escape(identifier)}\b", file_text)
    if match is None:
        return None
    start = match.start()
    depth = 0
    seen = False
    for index, char in enumerate(file_text[start:], start):
        if char == "{":
            depth += 1
            seen = True
        elif char == "}":
            depth -= 1
            if seen and depth == 0:
                return file_text[start : index + 1]
    return None


def _string_decls(rule_text: str) -> list[tuple[str, str, str]]:
    body = rule_text.split("strings:", 1)
    if len(body) != 2:
        return []
    section = body[1].split("condition:", 1)[0]
    decls = []
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("$"):
            continue
        name, rest = stripped.split("=", 1)
        rest = rest.strip()
        if not rest.startswith("/"):
            decls.append((name.strip(), rest, ""))
            continue
        cursor = 1
        while cursor < len(rest):
            if rest[cursor] == "\\" and cursor + 1 < len(rest):
                cursor += 2
                continue
            if rest[cursor] == "/":
                break
            cursor += 1
        pattern = rest[: cursor + 1]
        modifiers = rest[cursor + 1 :].strip()
        decls.append((name.strip(), pattern, modifiers))
    return decls


def _condition(rule_text: str) -> str:
    parts = rule_text.split("condition:", 1)
    if len(parts) != 2:
        return ""
    return parts[1].rsplit("}", 1)[0].strip()


def _observes(condition: str, identifier: str) -> dict[str, bool]:
    ident = re.escape(identifier)
    return {
        "length": bool(re.search(rf"!{ident}\b", condition)),
        "offset": bool(re.search(rf"@{ident}\b", condition)),
        "count": bool(re.search(rf"#{ident}\b", condition)),
        "boolean": bool(re.search(rf"(?<![@#!])\$?{ident}\b", condition)) if identifier != "$" else "$" in condition,
    }


def _compile_flags(source: str) -> tuple[int, list[tuple[str, str]]]:
    rules = yara.compile(source=source)
    with tempfile.NamedTemporaryFile(suffix=".yarc") as stream:
        rules.save(stream.name)
        data = Path(stream.name).read_bytes()
    arena = parse_compiled_file(data)
    ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
    graphs = []
    flags = ruleset.rules[0].strings[0].flags
    for ref in pattern_program_candidates(arena).get(ruleset.rules[0].strings[0].index, []):
        graphs.append(("forward", json.dumps(_canon(_graph(arena, ref.forward_offset)))))
        if ref.backward_offset is not None:
            graphs.append(("backward", json.dumps(_canon(_graph(arena, ref.backward_offset)))))
    return flags, graphs


def _matches(source: str, sample: bytes) -> list[tuple[int, int]]:
    rules = yara.compile(source=source)
    found = []
    for match in rules.match(data=sample):
        for string in match.strings:
            found.extend((item.offset, item.matched_length) for item in string.instances)
    return sorted(found)


def _wrap(pattern: str) -> str:
    body = pattern[1:pattern.rfind("/")]
    suffix = pattern[pattern.rfind("/") + 1 :]
    return f"/({body}){{1}}/{suffix}"


def main() -> None:
    original_arena, original = _load(ORIGINAL)
    candidate_arena, candidate = _load(CANDIDATE)
    original_map = {(rule.namespace, rule.identifier): rule for rule in original.rules}
    candidate_map = {(rule.namespace, rule.identifier): rule for rule in candidate.rules}
    files: dict[str, str] = {}
    for path in BUNDLE.glob("*.yar"):
        files[_namespace_from_filename(path.name)] = path.read_text(errors="replace")
    rows = []
    for key, rule in original_map.items():
        other = candidate_map[key]
        by_name: dict[str, list] = {}
        for item in other.strings:
            by_name.setdefault(item.identifier, []).append(item)
        cursors = {name: 0 for name in by_name}
        rule_text = _rule_text(files.get(rule.namespace, ""), rule.identifier) if rule.namespace in files else None
        decls = _string_decls(rule_text) if rule_text else []
        decl_cursors = {name: 0 for name, _, _ in decls}
        condition = _condition(rule_text) if rule_text else ""
        for left in rule.strings:
            slot = cursors[left.identifier]
            cursors[left.identifier] = slot + 1
            right = by_name[left.identifier][slot]
            if left.flags == right.flags:
                continue
            if not (left.flags & STRING_FLAGS_GREEDY_REGEXP) or (right.flags & STRING_FLAGS_GREEDY_REGEXP):
                continue
            left_refs = pattern_program_candidates(original_arena).get(left.index, [])
            right_refs = pattern_program_candidates(candidate_arena).get(right.index, [])
            left_graphs = [(_canon(_graph(original_arena, ref.forward_offset)), None if ref.backward_offset is None else _canon(_graph(original_arena, ref.backward_offset))) for ref in left_refs]
            right_graphs = [(_canon(_graph(candidate_arena, ref.forward_offset)), None if ref.backward_offset is None else _canon(_graph(candidate_arena, ref.backward_offset))) for ref in right_refs]
            lengths = []
            for ref in left_refs:
                lengths.append(_lengths(original_arena, ref.forward_offset))
            decl = None
            if decls:
                matches = [item for item in decls if item[0] == left.identifier]
                if slot < len(matches):
                    decl = matches[slot]
                    decl_cursors[left.identifier] = slot + 1
            experiment = None
            if decl and decl[1].startswith("/"):
                wrapped = _wrap(decl[1])
                base_source = f"rule R {{ strings: $a = {decl[1]} {decl[2]} condition: $a }}"
                wrap_source = f"rule R {{ strings: $a = {wrapped} {decl[2]} condition: $a }}"
                base_flags, base_graph = _compile_flags(base_source)
                wrap_flags, wrap_graph = _compile_flags(wrap_source)
                samples = []
                forward = left_refs[0].forward_offset if left_refs else None
                if forward is not None:
                    choices = _lengths(original_arena, forward) or []
                    concrete = {length: _concrete(original_arena, forward, length) for length in choices}
                    buffers = []
                    values = [item for item in concrete.values() if item is not None]
                    if values:
                        longest = max(values, key=len)
                        buffers.append(longest)
                        if len(values) > 1:
                            short = min(values, key=len)
                            if longest.startswith(short) and short != longest:
                                buffers.append(longest)
                        if left.flags & STRING_FLAGS_ASCII and left.flags & STRING_FLAGS_WIDE:
                            buffers.append(b"".join(bytes((byte, 0)) for byte in values[0]))
                            if len(values[0]) == 1:
                                buffers.append(bytes((values[0][0], 0)))
                    seen_samples = []
                    for sample in buffers:
                        if sample in seen_samples:
                            continue
                        seen_samples.append(sample)
                        base_hits = _matches(base_source, sample)
                        wrap_hits = _matches(wrap_source, sample)
                        samples.append({
                            "size": len(sample),
                            "sha256": hashlib.sha256(sample).hexdigest(),
                            "recovered_lengths": base_hits,
                            "fixed_repetition_lengths": wrap_hits,
                            "length_changed": base_hits != wrap_hits,
                        })
                experiment = {
                    "recovered_has_greedy_flag": bool(base_flags & STRING_FLAGS_GREEDY_REGEXP),
                    "wrapped_has_greedy_flag": bool(wrap_flags & STRING_FLAGS_GREEDY_REGEXP),
                    "automaton_preserved": base_graph == wrap_graph,
                    "samples": samples,
                }
            opcode_names = sorted({name for graph, _back in left_graphs for name, _op in graph})
            rows.append({
                "namespace": rule.namespace,
                "rule": rule.identifier,
                "string": left.identifier,
                "original_flags": left.flags,
                "candidate_flags": right.flags,
                "ascii": bool(left.flags & STRING_FLAGS_ASCII),
                "wide": bool(left.flags & STRING_FLAGS_WIDE),
                "regexp": bool(left.flags & STRING_FLAGS_REGEXP),
                "chained": left.chained_to_index is not None,
                "atom_programs": len(left_refs),
                "forward_graphs_equal": [item[0] for item in left_graphs] == [item[0] for item in right_graphs],
                "backward_graphs_equal": [item[1] for item in left_graphs] == [item[1] for item in right_graphs],
                "opcodes": opcode_names,
                "match_lengths": lengths,
                "condition": _observes(condition, left.identifier) if condition else None,
                "experiment": experiment,
            })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"count": len(rows), "rows": rows}, indent=2) + "\n")
    changed = 0
    preserved = 0
    for row in rows:
        experiment = row["experiment"] or {}
        samples = experiment.get("samples") or []
        if any(item["length_changed"] for item in samples):
            changed += 1
        if experiment.get("automaton_preserved") and experiment.get("wrapped_has_greedy_flag"):
            preserved += 1
        print(
            row["rule"],
            row["string"],
            "graphs", row["forward_graphs_equal"], row["backward_graphs_equal"],
            "lengths", row["match_lengths"],
            "ascii/wide", row["ascii"], row["wide"],
            "ops", ",".join(name for name in row["opcodes"] if name not in {"LITERAL", "MATCH"}),
            "wrap", experiment.get("automaton_preserved"), experiment.get("wrapped_has_greedy_flag"),
            "changed", any(item["length_changed"] for item in samples),
            "condition", row["condition"],
        )
    print("rows", len(rows), "length_changed", changed, "wrap_preserves_automaton", preserved)


if __name__ == "__main__":
    main()
