# ruff: noqa: E501
"""Write benign witnesses for the 16 greedy-flag strings.

The manifest records sizes and hashes only. Pattern text is not written.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

OUT = Path("build/phase19_3/samples")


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


def declarations(rule: str) -> list[tuple[str, str, str]]:
    section = rule.split("strings:", 1)[1].split("condition:", 1)[0]
    found = []
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("$"):
            continue
        name, rest = stripped.split("=", 1)
        rest = rest.strip()
        if not rest.startswith("/"):
            continue
        cursor = 1
        while cursor < len(rest):
            if rest[cursor] == "\\" and cursor + 1 < len(rest):
                cursor += 2
                continue
            if rest[cursor] == "/":
                break
            cursor += 1
        found.append((name.strip(), rest[1:cursor], rest[cursor + 1 :].strip()))
    return found


def sequences(body: str) -> list[list[set[int]]]:
    index = 0

    def parse_class(start: int) -> tuple[set[int], int]:
        cursor = start + 1
        negated = body[cursor] == "^"
        if negated:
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
                    "n": {10}, "r": {13}, "t": {9}, "s": space,
                    "S": set(range(256)) - space, "d": digit,
                    "D": set(range(256)) - digit, "w": word,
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
                    pieces = [left + right for left in pieces for right in flatten(item)]
                else:
                    pieces = [left + [item] for left in pieces]
            found.extend(pieces)
        return found

    return flatten(parse(""))


def concrete(seq: list[set[int]], *, wide: bool) -> bytes:
    chosen = bytes(min(item) for item in seq)
    if not wide:
        return chosen
    return b"".join(bytes((byte, 0)) for byte in chosen)


def main() -> None:
    targets = [
        ("00082-b0fa3edc3660-bartblaze-Prometei.yar.yar", "Prometei_PDB", "$", True),
        ("00082-b0fa3edc3660-bartblaze-Prometei.yar.yar", "Prometei_PDB", "$", True),
        ("00082-b0fa3edc3660-bartblaze-Prometei.yar.yar", "Prometei_PDB", "$", True),
        ("00145-d711e46f036a-inquest-Microsoft_Outlook_Phish.yar.yar", "Microsoft_Outlook_Phish", "$phish_marker_01", False),
        ("00145-d711e46f036a-inquest-Microsoft_Outlook_Phish.yar.yar", "Microsoft_Outlook_Phish", "$phish_marker_02", False),
        ("00145-d711e46f036a-inquest-Microsoft_Outlook_Phish.yar.yar", "Microsoft_Outlook_Phish", "$phish_marker_03", False),
        ("00474-25194d3abd06-sigbase-apt_waterbug.yar.yar", "WaterBug_wipbot_2013_core_PDF", "$a", False),
        ("00474-25194d3abd06-sigbase-apt_waterbug.yar.yar", "WaterBug_wipbot_2013_core_PDF", "$b", False),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar.yar", "DEADBITS_Crescentcore_DMG", "$str3", False),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar.yar", "DEADBITS_Crescentcore_DMG", "$str4", False),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar", "DEADBITS_Crescentcore_DMG", "$str5", False),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar.yar", "DEADBITS_Crescentcore_DMG", "$str14", False),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar.yar", "DITEKSHEN_MALWARE_Win_Horuseyesrat", "$s6", True),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar.yar", "DITEKSHEN_INDICATOR_RMM_Dwagent_Soundcapture", "$s2", False),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar.yar", "SIGNATURE_BASE_Waterbug_Wipbot_2013_Core_PDF", "$a", False),
        ("00916-9d8a371823b1-yaraforge-yara-rules-full.yar.yar", "SIGNATURE_BASE_Waterbug_Wipbot_2013_Core_PDF", "$b", False),
    ]
    # The forge file name ends in .yar.yar. Fix the one typo above by resolving existing paths.
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = []
    counter = 0
    cache: dict[str, str] = {}
    for filename, rule, string_name, wide in targets:
        path = Path("build/phase19_2/source-bundle/namespaces") / filename
        if not path.exists():
            path = Path("build/phase19_2/source-bundle/namespaces") / (filename + ".yar")
        text = cache.setdefault(str(path), path.read_text(errors="replace"))
        decls = declarations(rule_text(text, rule))
        matches = [item for item in decls if item[0] == string_name]
        # Anonymous "$" occurs three times. Each target row is repeated, so consume in order.
        used = sum(1 for row in manifest if row["rule"] == rule and row["string"] == string_name)
        _name, body, modifiers = matches[used]
        seqs = sequences(body)
        longest = max(seqs, key=len)
        sample = concrete(longest, wide="wide" in modifiers and wide)
        digest = hashlib.sha256(sample).hexdigest()
        name = f"greedy-{counter:02d}.bin"
        (OUT / name).write_bytes(sample)
        manifest.append({
            "file": name,
            "rule": rule,
            "string": string_name,
            "modifiers": modifiers,
            "size": len(sample),
            "sha256": digest,
            "alternative_widths": sorted({len(seq) for seq in seqs}),
        })
        counter += 1
    Path("build/phase19_3/witness-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("samples", len(manifest))


if __name__ == "__main__":
    main()
