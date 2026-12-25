"""Seeded, topology-grouped corpus generation for compiled pattern programs."""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PatternExample:
    identifier: str
    seed: int
    index: int
    difficulty: int
    structure: str
    split: str
    pattern: str
    family: str
    expected_recovery: str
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
            "pattern": self.pattern,
            "family": self.family,
            "expected_recovery": self.expected_recovery,
            "source": self.source,
            "source_sha256": hashlib.sha256(self.source.encode()).hexdigest(),
            "targeted_samples_hex": list(self.targeted_samples_hex),
            "source_exposed_to_recovery": False,
        }


_STRUCTURES: tuple[tuple[str, int, str, str], ...] = (
    ("simple_alternation", 2, "train", "supported"),
    ("kleene_star", 2, "train", "supported"),
    ("one_or_more", 2, "train", "supported"),
    ("character_class", 2, "train", "supported"),
    ("nested_alternation", 3, "valid", "supported"),
    ("optional_group", 3, "valid", "supported"),
    ("concat_alternations", 3, "valid", "supported"),
    ("forward_backward_gap", 3, "test", "supported"),
    ("bounded_group", 4, "test", "unresolved"),
    ("nested_bounded_group", 5, "test", "supported"),
    ("anchored_boundary", 4, "test", "supported_or_assertion_limited"),
    ("negated_masked_hex", 3, "test", "supported"),
    ("long_fragment_chain", 4, "test", "supported"),
    ("xor_range", 4, "test", "information_loss_investigation"),
    ("base64_transform", 4, "test", "information_loss_investigation"),
)


def generate_pattern_examples(*, count: int, seed: int) -> list[PatternExample]:
    if count < 1:
        raise ValueError("count must be positive")
    rng = random.Random(seed)
    examples: list[PatternExample] = []
    seen_sources: set[str] = set()
    candidate = 0
    while len(examples) < count:
        structure, difficulty, split, expected = _STRUCTURES[candidate % len(_STRUCTURES)]
        index = len(examples)
        identifier = f"Pattern_{index:06d}"
        pattern, family, samples = _build_pattern(structure, rng)
        source = _source(identifier, pattern)
        digest = hashlib.sha256(source.encode()).hexdigest()
        candidate += 1
        if digest in seen_sources:
            continue
        seen_sources.add(digest)
        examples.append(
            PatternExample(
                identifier,
                seed,
                index,
                difficulty,
                structure,
                split,
                pattern,
                family,
                expected,
                source,
                tuple(sample.hex() for sample in samples),
            )
        )
    return examples


def write_pattern_generation(output: Path, *, count: int, seed: int) -> dict[str, object]:
    output.mkdir(parents=True, exist_ok=True)
    sources = output / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    examples = generate_pattern_examples(count=count, seed=seed)
    manifest = output / "generation.jsonl"
    with manifest.open("w", encoding="utf-8") as stream:
        for item in examples:
            (sources / f"{item.identifier}.yar").write_text(item.source)
            stream.write(json.dumps(item.to_dict(), sort_keys=True) + "\n")
    split_structures: dict[str, set[str]] = {"train": set(), "valid": set(), "test": set()}
    for item in examples:
        split_structures[item.split].add(item.structure)
    leaks = sorted(
        left & right
        for index, left in enumerate(split_structures.values())
        for right in list(split_structures.values())[index + 1 :]
        if left & right
    )
    summary: dict[str, object] = {
        "schema_version": 1,
        "kind": "compiled_pattern_graphs",
        "seed": seed,
        "requested": count,
        "generated": len(examples),
        "structures": sorted({item.structure for item in examples}),
        "splits": {
            name: sum(item.split == name for item in examples)
            for name in ("train", "valid", "test")
        },
        "structure_leaks": leaks,
        "source_exposed_to_recovery": False,
        "training_authorized": False,
    }
    (output / "generation-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def _build_pattern(structure: str, rng: random.Random) -> tuple[str, str, list[bytes]]:
    a = chr(rng.randint(ord("a"), ord("h")))
    b = chr(rng.randint(ord("i"), ord("p")))
    c = chr(rng.randint(ord("q"), ord("x")))
    if structure == "simple_alternation":
        return f"/pre({a}|{b})post/", "regex", [f"pre{a}post".encode(), b"preZpost"]
    if structure == "kleene_star":
        return f"/{a}({b}{c})*z/", "regex", [f"{a}z".encode(), f"{a}{b}{c}{b}{c}z".encode()]
    if structure == "one_or_more":
        return f"/{a}({b}{c})+z/", "regex", [f"{a}{b}{c}z".encode(), f"{a}z".encode()]
    if structure == "character_class":
        return f"/{a}[a-f0-3]+{b}/", "regex", [f"{a}abc01{b}".encode(), f"{a}Z{b}".encode()]
    if structure == "nested_alternation":
        return f"/pre({a}|{b}({c}|d))post/", "regex", [f"pre{b}{c}post".encode()]
    if structure == "optional_group":
        return f"/{a}({b}{c})?z/", "regex", [f"{a}z".encode(), f"{a}{b}{c}z".encode()]
    if structure == "concat_alternations":
        return f"/{a}({b}|{b}{c})m(n|o)z/", "regex", [f"{a}{b}{c}mnz".encode()]
    if structure == "forward_backward_gap":
        gap = rng.randint(2, 12)
        return f"{{ 41 42 [{gap}-{gap + 2}] 43 44 }}", "hex", [b"AB" + b"X" * gap + b"CD"]
    if structure == "bounded_group":
        return f"/{a}({b}{c}){{2,4}}z/", "regex", [f"{a}{b}{c}{b}{c}z".encode()]
    if structure == "nested_bounded_group":
        return f"/{a}(({b}{c}){{1,2}}d){{1,2}}z/", "regex", [f"{a}{b}{c}dz".encode()]
    if structure == "anchored_boundary":
        return f"/^\\b{a}{b}[a-z]+{c}\\b$/", "regex", [f"{a}{b}abc{c}".encode()]
    if structure == "negated_masked_hex":
        return (
            "{ 41 ~B? ?? 43 }",
            "hex",
            [bytes.fromhex("41 A0 00 43"), bytes.fromhex("41 B0 00 43")],
        )
    if structure == "long_fragment_chain":
        gap = rng.randint(200, 260)
        return (
            f"{{ 41 42 43 44 [{gap}-{gap + 20}] 45 46 47 48 }}",
            "hex",
            [b"ABCD" + b"X" * gap + b"EFGH"],
        )
    word = f"probe{rng.getrandbits(32):08x}"
    if structure == "xor_range":
        low = rng.randint(1, 8)
        encoded = bytes(value ^ low for value in word.encode())
        return f'"{word}" xor({low}-{low + 3})', "xor", [encoded]
    if structure == "base64_transform":
        return f'"{word}" base64', "base64", [word.encode()]
    raise AssertionError(f"unknown pattern structure {structure}")


def _source(identifier: str, pattern: str) -> str:
    return (
        f"rule {identifier}\n"
        "{\n"
        "    strings:\n"
        f"        $a = {pattern}\n"
        "    condition:\n"
        "        $a\n"
        "}\n"
    )
