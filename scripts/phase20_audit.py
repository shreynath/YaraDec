# ruff: noqa: E501
"""Exhaustive normalized comparison of the original Mailstrix arena and the Phase 19.2 candidate."""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, "src")

from yaradec.binary.format import (
    STRING_FLAGS_BASE64,
    STRING_FLAGS_BASE64_WIDE,
    STRING_FLAGS_CHAIN_PART,
    STRING_FLAGS_DOT_ALL,
    STRING_FLAGS_FULL_WORD,
    STRING_FLAGS_GREEDY_REGEXP,
    STRING_FLAGS_HEXADECIMAL,
    STRING_FLAGS_NO_CASE,
    STRING_FLAGS_REGEXP,
    STRING_FLAGS_WIDE,
    STRING_FLAGS_XOR,
)
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import RuleSet, decode_ruleset
from yaradec.limits import LARGE_ARTIFACT
from yaradec.verification.ruleset_diff import compare_rules

ORIGINAL = Path(
    "build/phase16/public-artifacts/objects/sha256/f4/"
    "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
)
CANDIDATE = Path("build/phase19_2/recompiled.yarc")
OUT = Path("build/phase20")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load(path: Path):
    data = path.read_bytes()
    arena = parse_compiled_file(
        data,
        max_file_bytes=LARGE_ARTIFACT.max_file_bytes,
        max_relocations=LARGE_ARTIFACT.max_relocations,
    )
    return arena, decode_ruleset(arena, retain_pattern_evidence=False)


def _flag_census(ruleset: RuleSet) -> dict[str, int]:
    flags = {
        "hex": STRING_FLAGS_HEXADECIMAL,
        "nocase": STRING_FLAGS_NO_CASE,
        "wide": STRING_FLAGS_WIDE,
        "regexp": STRING_FLAGS_REGEXP,
        "fullword": STRING_FLAGS_FULL_WORD,
        "dot_all": STRING_FLAGS_DOT_ALL,
        "greedy": STRING_FLAGS_GREEDY_REGEXP,
        "xor": STRING_FLAGS_XOR,
        "base64": STRING_FLAGS_BASE64,
        "base64wide": STRING_FLAGS_BASE64_WIDE,
        "chain": STRING_FLAGS_CHAIN_PART,
    }
    return {
        name: sum(bool(string.flags & bit) for string in ruleset.strings) for name, bit in flags.items()
    }


def main() -> None:
    original_hash = _sha256(ORIGINAL)
    candidate_hash = _sha256(CANDIDATE)
    if original_hash != "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700":
        raise SystemExit("original hash mismatch")
    if candidate_hash != "0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e":
        raise SystemExit("candidate hash mismatch")
    allow = set()
    inventory = json.loads(Path("build/phase19_3/greedy-inventory.json").read_text())
    for row in inventory["rows"]:
        allow.add((row["namespace"], row["rule"], row["string"]))
    print("loading", flush=True)
    left_arena, left = _load(ORIGINAL)
    right_arena, right = _load(CANDIDATE)
    print("rules", len(left.rules), len(right.rules), "namespaces", len(left.namespaces), len(right.namespaces), flush=True)
    rows = compare_rules(left_arena, left, right_arena, right, greedy_allowlist=allow)
    counts = Counter(row.status for row in rows)
    reasons = Counter(reason for row in rows for reason in row.reasons)
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "rule-status.jsonl").open("w") as stream:
        for row in rows:
            stream.write(
                json.dumps(
                    {
                        "namespace": row.namespace,
                        "rule": row.identifier,
                        "ordinal": row.ordinal,
                        "status": row.status,
                        "reasons": list(row.reasons),
                    }
                )
                + "\n"
            )
    summary = {
        "schema": "yaradec.phase20-ruleset-diff/v1",
        "original_sha256": original_hash,
        "candidate_sha256": candidate_hash,
        "rules": len(rows),
        "status_counts": dict(counts),
        "reason_counts": dict(reasons),
        "namespace_count": {"original": len(left.namespaces), "candidate": len(right.namespaces)},
        "namespace_names_equal": set(left.namespaces) == set(right.namespaces),
        "string_counts": {"original": len(left.strings), "candidate": len(right.strings)},
        "original_string_flags": _flag_census(left),
        "original_rule_flags": {
            "private": sum(rule.private for rule in left.rules),
            "global": sum(rule.global_rule for rule in left.rules),
        },
        "externals": [{"type": item.type_name, "name": item.identifier} for item in left.externals],
        "acceptance_criteria": {
            "exact": "normalized condition, strings, metadata, and verifier graphs match, including flags. Condition regexes are compared as RE flags plus verifier code, not as file offsets. OP_OF argument order is not ignored unless the sets match.",
            "normalized_nonobservable": "the only difference is an allowlisted GREEDY_REGEXP bit whose verifier graph matches",
            "restricted_semantic_proof": "OP_OF set permutation, hex ?? encoded as MASKED(0) versus ANY on a DOT_ALL string, or a pure-literal regexp whose bytes equal a LITERAL-flagged payload",
            "matching_relevant_discrepancy": "any other structural or pattern difference",
        },
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary["status_counts"], indent=2))
    print("reasons", json.dumps(summary["reason_counts"], indent=2)[:2000])


if __name__ == "__main__":
    main()
