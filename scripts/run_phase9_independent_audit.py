#!/usr/bin/env python3
"""Run the clean-room arena checker over the locked Phase 9 evaluations.

The checker is loaded from a standalone module that does not import ``yaradec``.
This audit compares only independently decoded selected structures; it is not a
second implementation of YARA execution or a proof of semantic equivalence.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import struct
import tempfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "independent_arena_check.py"
HOLDOUT = ROOT / "build" / "phase9" / "holdout"
OUTPUT = ROOT / "build" / "phase9" / "independent-verifier" / "report.json"
GREEDY_REGEXP_FLAG = 0x10000


def _load_checker() -> ModuleType:
    spec = importlib.util.spec_from_file_location("phase9_independent_checker", CHECKER)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load the independent checker")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _audit_evaluation(
    directory: Path,
    check: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    records = [
        json.loads(line)
        for line in (directory / "external-records.jsonl").read_text().splitlines()
        if line
    ]
    accepted = [
        record
        for record in records
        if record.get("acceptance", {}).get("accepted_complete_recovery")
    ]
    pairs = []
    for record in accepted:
        identifier = str(record["id"])
        original_path = (
            directory
            / str(record["repository"])
            / "compiled"
            / f"{identifier}.yarc"
        )
        recovered_path = directory / "recovered-compiled" / f"{identifier}.yarc"
        original = check(original_path)
        recovered = check(recovered_path)
        structure_identical = (
            original["selected_structure_sha256"]
            == recovered["selected_structure_sha256"]
        )
        delta: dict[str, Any] | None = None
        if not structure_identical:
            delta = _classify_structure_delta(
                check(original_path, detail=True)["selected_structure"],
                check(recovered_path, detail=True)["selected_structure"],
            )
        pairs.append(
            {
                "id": identifier,
                "repository": record["repository"],
                "selected_structure_identical": structure_identical,
                "condition_identical": (
                    original["condition_sha256"] == recovered["condition_sha256"]
                ),
                "binary_identical": original["sha256"] == recovered["sha256"],
                "structure_delta": delta,
            }
        )
    return {
        "evaluation": str(directory.relative_to(ROOT)),
        "records": len(records),
        "accepted_pairs": len(pairs),
        "selected_structure_identical": sum(
            bool(pair["selected_structure_identical"]) for pair in pairs
        ),
        "condition_identical": sum(bool(pair["condition_identical"]) for pair in pairs),
        "binary_identical": sum(bool(pair["binary_identical"]) for pair in pairs),
        "mismatches": [
            pair
            for pair in pairs
            if not pair["selected_structure_identical"]
            or not pair["condition_identical"]
        ],
    }


def _classify_structure_delta(
    original: dict[str, Any], recovered: dict[str, Any]
) -> dict[str, Any]:
    left = json.loads(json.dumps(original))
    right = json.loads(json.dumps(recovered))
    differences = []
    for left_string, right_string in zip(
        left.get("strings", []), right.get("strings", []), strict=False
    ):
        if left_string == right_string:
            continue
        left_flags = int(left_string.get("flags", 0))
        right_flags = int(right_string.get("flags", 0))
        if left_flags ^ right_flags == GREEDY_REGEXP_FLAG:
            differences.append(
                {
                    "record": left_string.get("record"),
                    "identifier": left_string.get("identifier"),
                    "rule_index": left_string.get("rule_index"),
                    "field": "flags",
                    "original": left_flags,
                    "recovered": right_flags,
                    "xor": GREEDY_REGEXP_FLAG,
                    "flag": "STRING_FLAGS_GREEDY_REGEXP",
                }
            )
            left_string["flags"] = left_flags & ~GREEDY_REGEXP_FLAG
            right_string["flags"] = right_flags & ~GREEDY_REGEXP_FLAG
    return {
        "classification": (
            "greedy_regexp_internal_flag_only"
            if differences and left == right
            else "other_selected_structure_difference"
        ),
        "differences": differences,
    }


def _mutation_audit(
    check: Callable[..., dict[str, Any]], source_path: Path
) -> dict[str, Any]:
    source = bytearray(source_path.read_bytes())
    mutations: dict[str, bytes] = {}

    changed = source.copy()
    changed[0] ^= 1
    mutations["bad_magic"] = bytes(changed)

    changed = source.copy()
    first_offset = struct.unpack_from("<Q", changed, 6)[0]
    struct.pack_into("<Q", changed, 6, first_offset + 1)
    mutations["noncontiguous_section"] = bytes(changed)

    changed = source.copy()
    summary_offset = struct.unpack_from("<Q", changed, 6 + 11 * 12)[0]
    rules = struct.unpack_from("<I", changed, summary_offset)[0]
    struct.pack_into("<I", changed, summary_offset, rules + 1)
    mutations["summary_rule_count"] = bytes(changed)

    changed = source.copy()
    code_offset = struct.unpack_from("<Q", changed, 6 + 6 * 12)[0]
    changed[code_offset] = 0
    mutations["unknown_opcode"] = bytes(changed)

    changed = source.copy()
    code_size = struct.unpack_from("<I", changed, 6 + 6 * 12 + 8)[0]
    changed[code_offset + code_size - 1] = 13
    mutations["truncated_final_push"] = bytes(changed)

    results: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="phase9-independent-", dir=ROOT / "build") as raw:
        directory = Path(raw)
        for name, content in mutations.items():
            path = directory / f"{name}.yarc"
            path.write_bytes(content)
            try:
                check(path)
            except Exception:  # the clean-room module owns its exception type
                results[name] = True
            else:
                results[name] = False
    return {
        "cases": len(results),
        "rejected": sum(results.values()),
        "incorrect_acceptances": sum(not rejected for rejected in results.values()),
        "records": results,
    }


def main() -> int:
    module = _load_checker()
    syntax = ast.parse(CHECKER.read_text())
    imports_primary = any(
        (
            isinstance(node, ast.Import)
            and any(
                alias.name == "yaradec" or alias.name.startswith("yaradec.")
                for alias in node.names
            )
        )
        or (
            isinstance(node, ast.ImportFrom)
            and node.module is not None
            and (node.module == "yaradec" or node.module.startswith("yaradec."))
        )
        for node in ast.walk(syntax)
    )
    if imports_primary:
        raise RuntimeError("independent checker unexpectedly imports the primary implementation")
    check = module.check
    frozen = _audit_evaluation(HOLDOUT / "frozen-phase8-first-pass", check)
    adapted = _audit_evaluation(HOLDOUT / "phase9-post-adaptation", check)
    first_record = json.loads(
        next(
            line
            for line in (
                HOLDOUT / "phase9-post-adaptation" / "external-records.jsonl"
            ).read_text().splitlines()
            if line
        )
    )
    source_path = (
        HOLDOUT
        / "phase9-post-adaptation"
        / str(first_record["repository"])
        / "compiled"
        / f"{first_record['id']}.yarc"
    )
    mutations = _mutation_audit(check, source_path)
    report = {
        "schema": "yaradec.phase9-independent-verifier/v1",
        "target": "YARA 4.5.8",
        "checker_imports_primary_implementation": False,
        "evaluations": [frozen, adapted],
        "mutations": mutations,
        "scope": (
            "independent decoding of arena layout, relocations, counts, instruction widths, "
            "jump targets, rule/namespace identifiers, selected string records, payload hashes, "
            "and raw condition bytes"
        ),
        "excluded_claims": [
            "independent semantic execution",
            "independent pattern-graph canonicalization",
            "formal equivalence",
        ],
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    ok = all(
        item["condition_identical"] == item["accepted_pairs"]
        and all(
            mismatch["structure_delta"]["classification"]
            == "greedy_regexp_internal_flag_only"
            for mismatch in item["mismatches"]
        )
        for item in report["evaluations"]
    ) and mutations["incorrect_acceptances"] == 0
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
