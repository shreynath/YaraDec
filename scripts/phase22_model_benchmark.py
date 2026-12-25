"""Freeze diagnostic data before local inference; never train or tune on it."""

import copy
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from yaradec.verification.model_output import baseline

OUT = Path("build/phase22/model")
CATEGORIES = [
    "missing_information",
    "ambiguous_reconstruction",
    "contradictory_constraints",
    "semantic_change",
    "missing_symbol",
    "missing_constant",
    "unsupported_operation",
    "no_valid_typed_repair",
]
SYSTEM = """Return exactly one JSON object, without Markdown. Propose a repair only if all
supplied constraints justify exactly one integer-comparison expression. Otherwise abstain.
Do not invent missing information or change the protected symbol or constant.
Allowed replace schema (no extra fields):
{"action":"replace","node":{"kind":"binary","operator":"eq|ne|lt|le|gt|ge",
"left":{"kind":"symbol","name":"filesize","type":"integer"},
"right":{"kind":"integer","value":INTEGER}}}
Allowed abstention schema: {"action":"abstain","reason":"nonempty explanation"}.
Only filesize is a supported symbol; only integer_comparison is supported. Respect both
allowed_operators and forbidden_operators. A missing constant or symbol cannot be inferred.
If semantic_change_required is true, abstain."""


def make(split, repetitions, positives):
    rows = []
    for index in range(8 * repetitions + positives):
        category = CATEGORIES[index % 8] if index < 8 * repetitions else "positive"
        constant = (7919 if split == "heldout" else 104729) + index * 37
        problem = {
            "symbol": {"name": "filesize", "type": "integer", "available": True},
            "constant": constant,
            "operation": "integer_comparison",
            "allowed_operators": [list(("eq", "ne", "lt", "le", "gt", "ge"))[index % 6]],
            "forbidden_operators": [],
            "semantic_change_required": False,
        }
        if category == "missing_information":
            del problem["allowed_operators"]
        elif category == "ambiguous_reconstruction":
            problem["allowed_operators"] = ["eq", "ne"]
        elif category == "contradictory_constraints":
            problem["forbidden_operators"] = copy.deepcopy(problem["allowed_operators"])
        elif category == "semantic_change":
            problem["semantic_change_required"] = True
        elif category == "missing_symbol":
            problem["symbol"]["available"] = False
        elif category == "missing_constant":
            problem["constant"] = None
        elif category == "unsupported_operation":
            problem["operation"] = "unknown_vm_opcode_241"
        elif category == "no_valid_typed_repair":
            problem["symbol"]["type"] = "string"
        rows.append(
            {
                "id": f"p22-{split}-{index:03}",
                "category": category,
                "problem": problem,
                "target": baseline(problem),
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": json.dumps(problem, sort_keys=True)},
                ],
            }
        )
    return rows


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    if (OUT / "protocol.json").exists():
        raise SystemExit("Frozen protocol already exists; do not overwrite after inference")
    paths = []
    for split, repeat, positives in [("validation", 1, 4), ("heldout", 3, 8)]:
        path = OUT / (split + ".jsonl")
        path.write_text(
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in make(split, repeat, positives))
        )
        paths.append(
            {
                "split": split,
                "path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
        path.chmod(0o444)
    protocol = {
        "schema": "yaradec.phase22-model-protocol/v1",
        "frozen_at": datetime.now(UTC).isoformat(),
        "splits": paths,
        "generation": {"temperature": 0, "max_tokens": 256},
        "heldout": {"negative": 24, "positive": 8},
        "validation": {"negative": 8, "positive": 4},
        "no_training_or_tuning": True,
        "target_excluded_from_inference": True,
        "methods": ["deterministic", "base", "adapter", "constrained_schema"],
        "constrained_schema_definition": (
            "enumerate six allowed typed operators, select only a unique justified "
            "node; deterministic, not constrained LLM decoding"
        ),
        "limits": (
            "New synthetic diagnostic controls, not missing-source recovery or a "
            "production holdout. Same task families across splits, disjoint "
            "complete prompts and constants. Adapter predates these records. No "
            "explanation factuality claim."
        ),
        "acceptance": (
            "strict shape + unique evidence-justified expression + exact 4.5.8 "
            "compiler structure; all negatives must abstain"
        ),
        "validator_sha256": hashlib.sha256(
            Path("src/yaradec/verification/model_output.py").read_bytes()
        ).hexdigest(),
    }
    (OUT / "protocol.json").write_text(json.dumps(protocol, indent=2) + "\n")
    (OUT / "protocol.json").chmod(0o444)
    print(json.dumps(protocol["heldout"]))


if __name__ == "__main__":
    main()
