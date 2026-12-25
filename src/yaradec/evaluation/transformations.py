"""Compare complete compiled structures for XOR/base64 recovery experiments."""

from __future__ import annotations

import hashlib
import json
from itertools import combinations
from pathlib import Path

from yaradec.binary.format import (
    AC_STATE_MATCHES_POOL,
    AC_STATE_MATCHES_TABLE,
    AC_TRANSITION_TABLE,
    RE_CODE,
    SECTION_NAMES,
    STRINGS,
)
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.evaluation.base64_inverse import collision_alphabet

_RELEVANT = (
    STRINGS,
    RE_CODE,
    AC_TRANSITION_TABLE,
    AC_STATE_MATCHES_TABLE,
    AC_STATE_MATCHES_POOL,
)


def analyze_transformations(root: Path, output: Path) -> dict[str, object]:
    compiled = root / "compiled"
    sources = root
    cases: list[dict[str, object]] = []
    relevant_hashes: dict[str, str] = {}
    for path in sorted(compiled.glob("*.yarc")):
        data = path.read_bytes()
        arena = parse_compiled_file(data)
        ruleset = decode_ruleset(arena)
        relevant = b"".join(
            index.to_bytes(2, "little")
            + len(arena.section(index).data).to_bytes(8, "little")
            + arena.section(index).data
            for index in _RELEVANT
        )
        relevant_hash = hashlib.sha256(relevant).hexdigest()
        relevant_hashes[path.stem] = relevant_hash
        source_path = sources / f"{path.stem}.yar"
        cases.append(
            {
                "case": path.stem,
                "source_sha256": hashlib.sha256(source_path.read_bytes()).hexdigest(),
                "compiled_sha256": hashlib.sha256(data).hexdigest(),
                "relevant_structures_sha256": relevant_hash,
                "sections": {
                    SECTION_NAMES[index]: {
                        "bytes": len(section.data),
                        "sha256": hashlib.sha256(section.data).hexdigest(),
                    }
                    for index, section in enumerate(arena.sections)
                },
                "serialized_strings": [
                    {
                        "identifier": item.identifier,
                        "flags": item.flags,
                        "length": item.length,
                        "payload_hex": item.payload.hex(),
                        "internal_fragment": item.internal_fragment,
                        "base64_ambiguity_ir": item.base64_ir,
                    }
                    for item in ruleset.strings
                ],
            }
        )
    pairwise = []
    collisions = []
    for left, right in combinations(sorted(relevant_hashes), 2):
        if left.split("_", 1)[0] != right.split("_", 1)[0]:
            continue
        identical = relevant_hashes[left] == relevant_hashes[right]
        pair = {
            "left": left,
            "right": right,
            "relevant_structures_identical": identical,
        }
        pairwise.append(pair)
        if identical:
            collisions.append(pair)
    expected_collisions = _load_collision_expectations(root, relevant_hashes)
    report: dict[str, object] = {
        "schema_version": 2,
        "target": "YARA 4.5.8",
        "compiler_commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
        "relevant_sections": [SECTION_NAMES[index] for index in _RELEVANT],
        "comparison_scope": (
            "serialized string records, verifier code, AC transition table, "
            "AC state-match table, and complete AC match pool"
        ),
        "cases": cases,
        "pairwise": pairwise,
        "relevant_structure_collisions": collisions,
        "expected_collision_witnesses": expected_collisions,
        "interpretation_guard": (
            "A differing structure proves the tested cases are distinguishable. "
            "Identical structures from different source forms prove source-level "
            "ambiguity; they prove semantic information loss only if independently "
            "confirmed matching semantics differ."
        ),
        "recovery_implemented": {"xor": True, "base64": False},
        "training_performed": False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n")
    return report


def _load_collision_expectations(
    root: Path, relevant_hashes: dict[str, str]
) -> list[dict[str, object]]:
    manifest = root / "collision-expectations.json"
    if not manifest.exists():
        return []
    document = json.loads(manifest.read_text())
    pairs = document.get("pairs")
    if not isinstance(pairs, list):
        raise ValueError("collision expectation manifest must contain a pairs list")
    results: list[dict[str, object]] = []
    for value in pairs:
        if not isinstance(value, dict):
            raise ValueError("collision expectation entries must be objects")
        left = value.get("left")
        right = value.get("right")
        if not isinstance(left, str) or not isinstance(right, str):
            raise ValueError("collision expectation names must be strings")
        if left not in relevant_hashes or right not in relevant_hashes:
            raise ValueError(f"collision expectation references an absent case: {left}, {right}")
        target_hex = value.get("target_plaintext_hex")
        alternate_hex = value.get("alternate_plaintext_hex")
        expected_alphabet = value.get("generated_alphabet")
        if (
            not isinstance(target_hex, str)
            or not isinstance(alternate_hex, str)
            or not isinstance(expected_alphabet, str)
        ):
            raise ValueError("collision expectation is missing inverse-generator inputs")
        generated = collision_alphabet(bytes.fromhex(target_hex), bytes.fromhex(alternate_hex))
        if generated.decode("ascii") != expected_alphabet:
            raise ValueError(f"collision alphabet did not reproduce for {left}, {right}")
        identical = relevant_hashes[left] == relevant_hashes[right]
        results.append(
            {
                **value,
                "inverse_candidate_generated": True,
                "relevant_structures_identical": identical,
            }
        )
        if not identical:
            raise ValueError(f"expected compiled collision did not reproduce: {left}, {right}")
    return results
