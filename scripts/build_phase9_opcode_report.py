#!/usr/bin/env python3
"""Record source-verified status for the eleven Phase 8 decoded-only opcodes."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from yaradec.evaluation.external import (
    _normalized_ir,
    _normalized_patterns,
    _normalized_rules,
)
from yaradec.pipeline import recover_bytes

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/phase9/opcode-investigation"
OUTPUT = BUILD / "opcode-investigation.json"

INTERPRETER_ONLY: dict[str, dict[str, Any]] = {
    "OP_SET_M": {
        "code": 35,
        "exec_line": 910,
        "semantics": "peek by pop/push; store top into memory slot only when defined",
    },
    "OP_SWAPUNDEF": {
        "code": 36,
        "exec_line": 923,
        "semantics": "replace an undefined stack top with the selected memory slot",
    },
    "OP_JUNDEF_P": {
        "code": 44,
        "exec_line": 952,
        "semantics": "pop one value and jump when it is undefined",
    },
    "OP_JFALSE_P": {
        "code": 48,
        "exec_line": 1005,
        "semantics": "pop one defined value and jump when it is false",
    },
    "OP_JL_P": {
        "code": 51,
        "exec_line": 961,
        "semantics": "pop B then A and jump when signed integer A is less than B",
    },
    "OP_JLE_P": {
        "code": 52,
        "exec_line": 970,
        "semantics": "pop B then A and jump when signed integer A is at most B",
    },
    "OP_JZ_P": {
        "code": 62,
        "exec_line": 1023,
        "semantics": "pop one value and jump when its integer representation is zero",
    },
}

COMPILER_EMITTED: dict[str, dict[str, Any]] = {
    "OP_STR_TO_BOOL": {
        "code": 12,
        "exec_line": 2051,
        "grammar_line": 1342,
        "source_construct": "a string-valued expression in boolean context",
        "semantics": "pop a sized string and push whether its length is nonzero",
    },
    "OP_MATCHES": {
        "code": 40,
        "exec_line": 2002,
        "grammar_line": 1379,
        "source_construct": "string_expression matches /regexp/",
        "semantics": "execute the compiled regexp against the complete sized string",
    },
    "OP_OF_FOUND_IN": {
        "code": 75,
        "exec_line": 1728,
        "grammar_line": 1851,
        "source_construct": "quantifier of string_set in (start..end)",
        "semantics": "count set members with a match whose start offset is in the range",
    },
    "OP_OF_FOUND_AT": {
        "code": 79,
        "exec_line": 1806,
        "grammar_line": 1904,
        "source_construct": "quantifier of string_set at offset",
        "semantics": "count set members with a match at the exact offset",
    },
}


def main() -> int:
    original = recover_bytes((BUILD / "remaining-condition-opcodes.yarc").read_bytes())
    recovered = recover_bytes(
        (BUILD / "remaining-condition-opcodes.recovered.yarc").read_bytes()
    )
    counts = Counter(item.name for item in original.instructions)
    runtime = json.loads((BUILD / "exact-validation.json").read_text())
    structural = {
        "normalized_condition_instructions_identical": (
            _normalized_rules(original) == _normalized_rules(recovered)
        ),
        "typed_ir_identical": _normalized_ir(original) == _normalized_ir(recovered),
        "normalized_patterns_identical": (
            _normalized_patterns(original) == _normalized_patterns(recovered)
        ),
    }
    entries = []
    for name, details in COMPILER_EMITTED.items():
        entries.append(
            {
                "name": name,
                **details,
                "definition": f"libyara/include/yara/exec.h:{60 + details['code'] - 12}",
                "interpreter": f"libyara/exec.c:{details['exec_line']}",
                "compiler_emitter": f"libyara/grammar.y:{details['grammar_line']}",
                "compiler_emitted": True,
                "fixture_execution_count": counts[name],
                "status": "reconstructed",
                "tests": ["tests/test_remaining_condition_opcodes.py"],
            }
        )
    for name, details in INTERPRETER_ONLY.items():
        entries.append(
            {
                "name": name,
                **details,
                "definition": "libyara/include/yara/exec.h",
                "interpreter": f"libyara/exec.c:{details['exec_line']}",
                "compiler_emitter": None,
                "compiler_emitted": False,
                "fixture_execution_count": 0,
                "status": "decoded_only",
                "reason": (
                    "no emitter reference exists in pinned 4.5.8 source; arbitrary "
                    "hand-crafted bytecode is not accepted as a YARA source construct"
                ),
            }
        )
    report = {
        "schema": "yaradec.phase9-opcode-investigation/v1",
        "target": {
            "yara_version": "4.5.8",
            "commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
        },
        "phase8_decoded_only": 11,
        "newly_reconstructed": len(COMPILER_EMITTED),
        "remaining_decoded_only": len(INTERPRETER_ONLY),
        "entries": sorted(entries, key=lambda item: int(item["code"])),
        "exact_fixture": {
            "rules": 4,
            "structural": structural,
            "runtime_samples": runtime["samples"],
            "runtime_agreed": runtime["agreed"],
            "runtime_engine": runtime["engine"],
            "formal_equivalence": False,
        },
        "all_structural_gates_passed": all(structural.values()),
        "training_performed": False,
        "model_inference_performed": False,
    }
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["all_structural_gates_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
