"""Seeded grammar-based generation of nonmalicious YARA rules."""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SyntheticExample:
    identifier: str
    seed: int
    index: int
    difficulty: int
    structure: str
    split: str
    condition: str
    source: str
    targeted_samples_hex: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "identifier": self.identifier,
            "seed": self.seed,
            "index": self.index,
            "difficulty": self.difficulty,
            "structure": self.structure,
            "split": self.split,
            "condition": self.condition,
            "source": self.source,
            "source_sha256": hashlib.sha256(self.source.encode()).hexdigest(),
            "targeted_samples_hex": list(self.targeted_samples_hex),
        }


_TEMPLATES: tuple[tuple[str, int, str], ...] = (
    ("filesize_lt", 1, "train"),
    ("filesize_interval", 1, "train"),
    ("uint8_equal", 1, "train"),
    ("uint16_arithmetic", 2, "train"),
    ("bitwise_mask", 2, "train"),
    ("string_boolean", 1, "train"),
    ("string_count", 2, "train"),
    ("string_at", 2, "train"),
    ("string_in", 2, "train"),
    ("two_of_explicit", 2, "train"),
    ("all_of_them", 2, "train"),
    ("nested_and_or", 3, "train"),
    ("integer_modulo", 2, "train"),
    ("big_endian_read", 2, "train"),
    ("quantified_with_filesize", 3, "valid"),
    ("string_set_iteration", 4, "valid"),
    ("text_enumeration_iteration", 4, "valid"),
    ("string_positions", 3, "test"),
    ("integer_range_iteration", 4, "test"),
    ("nested_loop_boolean", 4, "test"),
)


def generate_examples(*, count: int, seed: int) -> list[SyntheticExample]:
    if count < 1:
        raise ValueError("count must be positive")
    rng = random.Random(seed)
    examples: list[SyntheticExample] = []
    seen_sources: set[str] = set()
    candidate = 0
    while len(examples) < count:
        structure, difficulty, split = _TEMPLATES[candidate % len(_TEMPLATES)]
        index = len(examples)
        identifier = f"Synthetic_{index:06d}"
        condition, strings, samples = _build(structure, rng)
        source = _source(identifier, strings, condition)
        digest = hashlib.sha256(source.encode()).hexdigest()
        candidate += 1
        if digest in seen_sources:
            continue
        seen_sources.add(digest)
        examples.append(
            SyntheticExample(
                identifier=identifier,
                seed=seed,
                index=index,
                difficulty=difficulty,
                structure=structure,
                split=split,
                condition=condition,
                source=source,
                targeted_samples_hex=tuple(sample.hex() for sample in samples),
            )
        )
    return examples


def write_generation(output: Path, *, count: int, seed: int) -> dict[str, object]:
    sources = output / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    examples = generate_examples(count=count, seed=seed)
    manifest = output / "generation.jsonl"
    with manifest.open("w", encoding="utf-8") as stream:
        for item in examples:
            (sources / f"{item.identifier}.yar").write_text(item.source)
            stream.write(json.dumps(item.to_dict(), sort_keys=True) + "\n")
    summary = {
        "seed": seed,
        "requested": count,
        "generated": len(examples),
        "structures": len({item.structure for item in examples}),
        "splits": {
            split: sum(item.split == split for item in examples)
            for split in ("train", "valid", "test")
        },
        "manifest": str(manifest),
    }
    (output / "generation-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def _build(
    structure: str,
    rng: random.Random,
) -> tuple[str, list[tuple[str, str]], list[bytes]]:
    size = rng.randint(8, 4096)
    offset = rng.randint(0, 7)
    value = rng.randint(1, 255)
    addend = rng.randint(1, 31)
    left = rng.randint(0, 0xFFFF - addend)
    word = left + addend
    token = f"token_{rng.getrandbits(32):08x}"
    other = f"other_{rng.getrandbits(32):08x}"
    third = f"third_{rng.getrandbits(32):08x}"
    strings = [("$a", token), ("$b", other), ("$c", third)]
    target = bytearray(b"X" * (offset + 2))
    target[offset] = value
    samples = [b"", bytes(target), token.encode(), f"{token} {other}".encode()]
    if structure == "filesize_lt":
        condition = f"filesize < {size}"
        samples.extend([b"A" * (size - 1), b"A" * size])
        return condition, [], samples
    if structure == "filesize_interval":
        low = rng.randint(1, 64)
        high = low + rng.randint(2, 128)
        return f"filesize >= {low} and filesize < {high}", [], [b"A" * low, b"A" * high]
    if structure == "uint8_equal":
        return f"uint8({offset}) == {value}", [], samples
    if structure == "uint16_arithmetic":
        raw = left.to_bytes(2, "little")
        return f"uint16(0) + {addend} == {word}", [], [raw, b"", b"\x00\x00"]
    if structure == "bitwise_mask":
        mask = rng.choice((1, 3, 7, 15, 31, 63, 127, 255))
        return f"uint8({offset}) & {mask} == {value & mask}", [], samples
    if structure == "string_boolean":
        return "$a and not $b", strings[:2], samples
    if structure == "string_count":
        return "#a >= 2", strings[:1], [token.encode() * 2, token.encode(), b""]
    if structure == "string_at":
        at = rng.randint(0, 16)
        return f"$a at {at}", strings[:1], [b"X" * at + token.encode(), token.encode()]
    if structure == "string_in":
        end = len(token) + rng.randint(1, 32)
        return f"$a in (0..{end})", strings[:1], [token.encode(), b"X" * (end + 1) + token.encode()]
    if structure == "two_of_explicit":
        return "2 of ($a, $b, $c)", strings, samples
    if structure == "all_of_them":
        return "all of them", strings, [f"{token}{other}{third}".encode(), token.encode()]
    if structure == "nested_and_or":
        return "$a and ($b or $c)", strings, samples
    if structure == "integer_modulo":
        divisor = rng.randint(2, 31)
        remainder = value % divisor
        return f"uint8({offset}) % {divisor} == {remainder}", [], samples
    if structure == "big_endian_read":
        be_value = rng.randint(1, 0xFFFF)
        return f"uint16be(0) == {be_value}", [], [be_value.to_bytes(2, "big"), b"\x00\x00"]
    if structure == "quantified_with_filesize":
        return f"filesize < {size} and 2 of them", strings, samples
    if structure == "string_set_iteration":
        return "for any of ($a, $b, $c) : ($ at 0 or # >= 1)", strings, samples
    if structure == "text_enumeration_iteration":
        return 'for any s in ("alpha", "beta") : (s contains "ph")', [], [b"", b"alpha"]
    if structure == "string_positions":
        limit = rng.randint(len(token) + 1, 128)
        return f"#a >= 1 and @a[1] < {limit} and !a[1] == {len(token)}", strings[:1], samples
    if structure == "integer_range_iteration":
        last = rng.randint(1, 7)
        return f"for any i in (0..{last}) : (uint8(i) == {value})", [], samples
    if structure == "nested_loop_boolean":
        last = rng.randint(1, 5)
        return (
            f"filesize < {size} and "
            f"(for any i in (0..{last}) : (uint8(i) == {value} or uint8(i) == 0))"
        ), [], samples
    raise AssertionError(f"unknown synthetic structure {structure}")


def _source(identifier: str, strings: list[tuple[str, str]], condition: str) -> str:
    lines = [f"rule {identifier}", "{"]
    if strings:
        lines.append("    strings:")
        for name, payload in strings:
            lines.append(f'        {name} = "{payload}"')
    lines.extend(["    condition:", f"        {condition}", "}", ""])
    return "\n".join(lines)
