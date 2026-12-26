"""Expanded, structure-held-out corpus for scratch-model capacity tiers."""

from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

from yaradec.training.generator import SyntheticExample, _build, _source

_ORIGINAL = (
    "filesize_lt",
    "filesize_interval",
    "uint8_equal",
    "uint16_arithmetic",
    "bitwise_mask",
    "string_boolean",
    "string_count",
    "string_at",
    "string_in",
    "two_of_explicit",
    "all_of_them",
    "nested_and_or",
    "integer_modulo",
    "big_endian_read",
    "quantified_with_filesize",
    "string_set_iteration",
    "text_enumeration_iteration",
    "string_positions",
    "integer_range_iteration",
    "nested_loop_boolean",
)

_EXPANDED = (
    "filesize_eq",
    "filesize_or_uint",
    "numeric_and",
    "numeric_or",
    "bitwise_or",
    "bitwise_xor",
    "shift_left",
    "shift_right",
    "subtraction",
    "multiplication",
    "division",
    "uint32_equal",
    "int8_negative",
    "string_three_and",
    "count_exact",
    "string_offset",
    "string_length",
    "any_of_them",
    "one_of_explicit",
    "quantified_nested",
    "integer_modulo_reuse",
)

_STRUCTURES = _ORIGINAL + _EXPANDED


def generate_scratch_examples(*, count: int, seed: int) -> list[SyntheticExample]:
    if count < 1:
        raise ValueError("count must be positive")
    rng = random.Random(seed)
    examples: list[SyntheticExample] = []
    seen_sources: set[str] = set()
    candidate = 0
    while len(examples) < count:
        structure_index = candidate % len(_STRUCTURES)
        structure = _STRUCTURES[structure_index]
        split = "train" if structure_index < 30 else "valid" if structure_index < 35 else "test"
        difficulty = 1 + structure_index // 10
        index = len(examples)
        identifier = f"Scratch_{index:06d}"
        if structure in _ORIGINAL:
            condition, strings, samples = _build(structure, rng)
        else:
            condition, strings, samples = _build_expanded(structure, rng)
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


def write_scratch_generation(output: Path, *, count: int, seed: int) -> dict[str, object]:
    sources = output / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    examples = generate_scratch_examples(count=count, seed=seed)
    manifest = output / "generation.jsonl"
    with manifest.open("w", encoding="utf-8") as stream:
        for item in examples:
            (sources / f"{item.identifier}.yar").write_text(item.source)
            stream.write(json.dumps(item.to_dict(), sort_keys=True) + "\n")
    summary = {
        "schema": "yaradec.scratch-corpus/v2",
        "seed": seed,
        "requested": count,
        "generated": len(examples),
        "structures": len(_STRUCTURES),
        "splits": {
            split: sum(item.split == split for item in examples)
            for split in ("train", "valid", "test")
        },
        "structures_by_split": {
            split: sorted({item.structure for item in examples if item.split == split})
            for split in ("train", "valid", "test")
        },
        "manifest": str(manifest),
    }
    (output / "generation-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def _build_expanded(
    structure: str, rng: random.Random
) -> tuple[str, list[tuple[str, str]], list[bytes]]:
    size = rng.randint(8, 4096)
    offset = rng.randint(0, 7)
    value = rng.randint(1, 127)
    addend = rng.randint(1, 15)
    word = rng.randint(addend + 1, 0xFFFF)
    token = f"token_{rng.getrandbits(32):08x}"
    other = f"other_{rng.getrandbits(32):08x}"
    third = f"third_{rng.getrandbits(32):08x}"
    strings = [("$a", token), ("$b", other), ("$c", third)]
    samples = [b"", token.encode(), f"{token}{other}".encode()]
    if structure == "filesize_eq":
        return f"filesize == {size}", [], [b"A" * size, b"A" * (size + 1)]
    if structure == "filesize_or_uint":
        return f"filesize < {size} or uint8({offset}) == {value}", [], samples
    if structure == "numeric_and":
        return (
            f"uint8({offset}) == {value} and uint16(0) + {addend} == {word + addend}",
            [],
            samples,
        )
    if structure == "numeric_or":
        return f"uint8({offset}) == {value} or uint16be(0) == {word}", [], samples
    if structure == "bitwise_or":
        mask = rng.choice((1, 3, 7, 15, 31, 63))
        return f"uint8({offset}) | {mask} == {value | mask}", [], samples
    if structure == "bitwise_xor":
        mask = rng.choice((1, 3, 7, 15, 31, 63))
        return f"uint8({offset}) ^ {mask} == {value ^ mask}", [], samples
    if structure == "shift_left":
        shift = rng.randint(1, 3)
        return f"uint8({offset}) << {shift} == {value << shift}", [], samples
    if structure == "shift_right":
        shift = rng.randint(1, 3)
        return f"uint8({offset}) >> {shift} == {value >> shift}", [], samples
    if structure == "subtraction":
        return f"uint16(0) - {addend} == {word - addend}", [], samples
    if structure == "multiplication":
        factor = rng.randint(2, 5)
        multiplicand = 1 if rng.random() < 0.25 else value
        if multiplicand == 1 and rng.random() < 0.5:
            offset = factor
        return (
            f"uint8({offset}) * {factor} == {multiplicand * factor}",
            [],
            samples,
        )
    if structure == "division":
        divisor = rng.randint(2, 7)
        dividend = divisor * divisor if rng.random() < 0.25 else value
        if dividend == divisor * divisor and rng.random() < 0.5:
            offset = divisor
        return f"uint8({offset}) \\ {divisor} == {dividend // divisor}", [], samples
    if structure == "uint32_equal":
        integer = rng.randint(1, 0xFFFFFFFF)
        return f"uint32(0) == {integer}", [], [integer.to_bytes(4, "little")]
    if structure == "int8_negative":
        integer = -rng.randint(1, 127)
        return f"int8({offset}) == {integer}", [], samples
    if structure == "string_three_and":
        return "$a and $b and not $c", strings, samples
    if structure == "count_exact":
        return "#a == 2", strings[:1], [token.encode() * 2, token.encode()]
    if structure == "string_offset":
        at = rng.randint(0, 16)
        return f"@a == {at}", strings[:1], [b"X" * at + token.encode()]
    if structure == "string_length":
        return f"!a == {len(token)}", strings[:1], [token.encode()]
    if structure == "any_of_them":
        return "any of them", strings, samples
    if structure == "one_of_explicit":
        return "1 of ($a, $b, $c)", strings, samples
    if structure == "quantified_nested":
        return f"($a or $b) and filesize < {size}", strings[:2], samples
    if structure == "integer_modulo_reuse":
        reused = rng.randint(2, 7)
        return (
            f"uint8({reused}) % {reused} == {value % reused}",
            [],
            samples,
        )
    raise AssertionError(f"unknown expanded scratch structure {structure}")
