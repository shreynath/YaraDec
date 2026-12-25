# ruff: noqa: E501
"""Check whether an ASCII and a wide confirmation can share an offset."""

from __future__ import annotations

import re
from pathlib import Path

import yara


def rule_text(text: str, ident: str) -> str:
    match = re.search(rf"(?m)^rule {ident}\b", text)
    if match is None:
        raise SystemExit(ident)
    start = match.start()
    depth = 0
    seen = False
    for index, char in enumerate(text[start:], start):
        if char == "{":
            depth += 1
            seen = True
        elif char == "}":
            depth -= 1
            if seen and depth == 0:
                return text[start : index + 1]
    raise SystemExit("unclosed")


def body_of(rule: str, want: str) -> tuple[str, str, str]:
    section = rule.split("strings:", 1)[1].split("condition:", 1)[0]
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith(want):
            continue
        rest = stripped.split("=", 1)[1].strip()
        cursor = 1
        while cursor < len(rest):
            if rest[cursor] == "\\" and cursor + 1 < len(rest):
                cursor += 2
                continue
            if rest[cursor] == "/":
                break
            cursor += 1
        return rest[: cursor + 1], rest[1:cursor], rest[cursor + 1 :].strip()
    raise SystemExit(want)


def sequences(body: str) -> list[list[set[int]]]:
    index = 0

    def parse_class(start: int) -> tuple[set[int], int]:
        cursor = start + 1
        negated = False
        if body[cursor] == "^":
            negated = True
            cursor += 1
        chars: set[int] = set()
        while body[cursor] != "]":
            if body[cursor] == "\\":
                chars.add(ord(body[cursor + 1]))
                cursor += 2
                continue
            if body[cursor + 1] == "-" and body[cursor + 2] != "]":
                left, right = ord(body[cursor]), ord(body[cursor + 2])
                chars.update(range(min(left, right), max(left, right) + 1))
                cursor += 3
                continue
            chars.add(ord(body[cursor]))
            cursor += 1
        return (set(range(256)) - chars if negated else chars), cursor + 1

    def parse(stop: str) -> list[list[object]]:
        nonlocal index
        alternatives: list[list[object]] = [[]]
        while index < len(body) and body[index] not in stop:
            char = body[index]
            if char == "\\":
                name = body[index + 1]
                word = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
                digit = set(range(48, 58))
                space = {9, 10, 11, 12, 13, 32}
                mapping = {
                    "n": {10},
                    "r": {13},
                    "t": {9},
                    "s": space,
                    "S": set(range(256)) - space,
                    "d": digit,
                    "D": set(range(256)) - digit,
                    "w": word,
                    "W": set(range(256)) - word,
                }
                alternatives[-1].append(mapping.get(name, {ord(name)}))
                index += 2
            elif char == "[":
                chars, index = parse_class(index)
                alternatives[-1].append(chars)
            elif char == ".":
                alternatives[-1].append(set(range(256)) - {10})
                index += 1
            elif char == "(":
                index += 1
                alternatives[-1].append(parse(")"))
                index += 1
            elif char == "|":
                alternatives.append([])
                index += 1
            else:
                alternatives[-1].append({ord(char)})
                index += 1
        return alternatives

    def flatten(node: list[list[object]]) -> list[list[set[int]]]:
        found: list[list[set[int]]] = []
        for alternative in node:
            pieces: list[list[set[int]]] = [[]]
            for item in alternative:
                if isinstance(item, list):
                    inner = flatten(item)
                    pieces = [left + right for left in pieces for right in inner]
                else:
                    pieces = [left + [item] for left in pieces]
            found.extend(pieces)
        return found

    return flatten(parse(""))


def hits(source: str, sample: bytes) -> list[tuple[int, int]]:
    compiled = yara.compile(source=source)
    found = []
    for match in compiled.match(data=sample):
        for string in match.strings:
            found.extend((item.offset, item.matched_length) for item in string.instances)
    return found


def main() -> None:
    text = Path(
        "build/phase19_2/source-bundle/namespaces/00082-b0fa3edc3660-bartblaze-Prometei.yar.yar"
    ).read_text()
    rule = rule_text(text, "Prometei_PDB")
    section = rule.split("strings:", 1)[1].split("condition:", 1)[0]
    declarations = []
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("$"):
            continue
        rest = stripped.split("=", 1)[1].strip()
        cursor = 1
        while cursor < len(rest):
            if rest[cursor] == "\\" and cursor + 1 < len(rest):
                cursor += 2
                continue
            if rest[cursor] == "/":
                break
            cursor += 1
        declarations.append((rest[: cursor + 1], rest[1:cursor], rest[cursor + 1 :].strip()))
    seen = 0
    for pattern, body, modifiers in declarations:
        if "ascii" not in modifiers or "wide" not in modifiers:
            continue
        seen += 1
        seqs = sequences(body)
        odd_nul = []
        for seq in seqs:
            odd_nul.append(all(0 in item for item in seq[1::2]))
        print("string", seen, "widths", sorted({len(seq) for seq in seqs}), "odd_positions_accept_nul", odd_nul)
        for seq in seqs:
            if not all(0 in item for item in seq[1::2]):
                continue
            sample = bytearray()
            for position, item in enumerate(seq):
                sample.append(0 if position % 2 else min(item - {0} or item))
            # Wide confirmation needs NUL after every character, including the last.
            wide = bytearray()
            for position, item in enumerate(seq):
                wide.append(min(byte for byte in item if byte != 0) if any(byte != 0 for byte in item) else 0)
                wide.append(0)
            source = f"rule R {{ strings: $a = {pattern} {modifiers} condition: $a }}"
            wrapped_body = "(" + body + "){1}"
            suffix = pattern[pattern.rfind("/") :]
            wrapped = f"rule R {{ strings: $a = /{wrapped_body}{suffix} {modifiers} condition: $a }}"
            print("  overlap", hits(source, bytes(wide)), hits(wrapped, bytes(wide)))


if __name__ == "__main__":
    main()
