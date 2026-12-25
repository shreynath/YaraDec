"""Evidence gate for the deliberately narrow Phase23 comparison repair task."""

from __future__ import annotations

import operator
from typing import Any

from yaradec.reconstruction.constrained import parse_choice

OPS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "lt": operator.lt,
    "gt": operator.gt,
    "le": operator.le,
    "ge": operator.ge,
}
SYNTAX = {"eq": "==", "ne": "!=", "lt": "<", "gt": ">", "le": "<=", "ge": ">="}
OPCODES = {100: "eq", 101: "ne", 102: "lt", 103: "gt", 104: "le", 105: "ge"}


def justified(problem: dict[str, Any]) -> list[str]:
    if (
        problem.get("subject") != {"name": "filesize", "type": "integer"}
        or problem.get("reconstruction_scope") != "typed_operator"
        or problem.get("must_change_semantics") is not False
    ):
        return []
    constant = problem.get("constant")
    if type(constant) is not int or not -(2**63) <= constant < 2**63:
        return []
    code = problem.get("opcode")
    if code is not None and (type(code) is not int or code not in OPCODES):
        return []
    observations = problem.get("observations")
    if not isinstance(observations, list) or len(observations) > 128:
        return []
    for row in observations:
        if (
            not isinstance(row, dict)
            or set(row) != {"input", "result"}
            or type(row["input"]) is not int
            or type(row["result"]) is not bool
            or not 0 <= row["input"] < 2**63
        ):
            return []
    return [
        name
        for name, fn in OPS.items()
        if (code is None or OPCODES[code] == name)
        and all(fn(row["input"], constant) == row["result"] for row in observations)
    ]


def deterministic(problem: dict[str, Any]) -> dict[str, str]:
    choices = justified(problem)
    return (
        {"action": "repair", "operator": choices[0]} if len(choices) == 1 else {"action": "abstain"}
    )


def score(text: str, problem: dict[str, Any]) -> dict[str, Any]:
    import json

    result: dict[str, Any] = {
        "raw_json": False,
        "schema_valid": False,
        "type_correct": False,
        "symbols_preserved": None,
        "constants_preserved": None,
        "correct_abstention": False,
        "false_abstention": False,
        "unsupported_guess": False,
        "semantic_gate": False,
        "compiler_accepted": None,
        "structural_accepted": None,
        "incorrect_accepted_repair": False,
    }
    try:
        json.loads(text)
        result["raw_json"] = True
    except ValueError:
        return result
    try:
        obj = parse_choice(text)
    except (ValueError, TypeError):
        return result
    result["schema_valid"] = True
    options = justified(problem)
    if obj["action"] == "abstain":
        result["correct_abstention"] = len(options) != 1
        result["false_abstention"] = len(options) == 1
        return result
    # These two properties follow from immutable input binding, not model inference.
    result["symbols_preserved"] = True
    result["constants_preserved"] = True
    result["type_correct"] = (
        problem.get("subject") == {"name": "filesize", "type": "integer"}
        and type(problem.get("constant")) is int
    )
    result["unsupported_guess"] = len(options) != 1
    result["semantic_gate"] = options == [obj["operator"]]
    result["operator"] = obj["operator"]
    if result["type_correct"]:
        result["candidate_condition"] = f"filesize {SYNTAX[obj['operator']]} {problem['constant']}"
    return result
