"""Strict, bounded typed proposal checks for the Phase 22 diagnostic protocol.

This validates a deliberately small integer comparison language, not arbitrary
YARA IR or natural-language explanation correctness. Compilation is a separate gate.
"""

from __future__ import annotations

import json
from typing import Any

OPS = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}


def permitted(problem: dict[str, Any]) -> list[str]:
    """Find justified repairs from supplied evidence, without benchmark labels."""
    if problem.get("symbol") != {"name": "filesize", "type": "integer", "available": True}:
        return []
    value = problem.get("constant")
    if type(value) is not int or not -(2**63) <= value < 2**63:
        return []
    if problem.get("operation") != "integer_comparison" or problem.get("semantic_change_required"):
        return []
    allowed = problem.get("allowed_operators")
    forbidden = problem.get("forbidden_operators")
    if not isinstance(allowed, list) or not isinstance(forbidden, list):
        return []
    return sorted(set(allowed) & set(OPS) - set(forbidden))


def baseline(problem: dict[str, Any], *, constrained: bool = False) -> dict[str, Any]:
    candidates = permitted(problem)
    if len(candidates) != 1:
        return {"action": "abstain", "reason": "No unique justified typed repair."}
    return {
        "action": "replace",
        "node": {
            "kind": "binary",
            "operator": candidates[0],
            "left": {"kind": "symbol", "name": "filesize", "type": "integer"},
            "right": {"kind": "integer", "value": problem["constant"]},
        },
    }


def validate(text: str, problem: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = dict.fromkeys(
        [
            "parseable_json",
            "correct_schema",
            "valid_node_types",
            "required_fields_present",
            "type_correct_references",
            "protected_symbols_preserved",
            "constants_preserved",
            "correct_operator",
            "structurally_acceptable",
            "semantically_acceptable",
            "correct_abstention",
            "incorrect_abstention",
            "unsupported_confident_guess",
            "false_acceptance",
            "correct_accepted_proposal",
        ],
        False,
    )
    result["compiler_valid"] = None
    result["compiler_structure_equal"] = None
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return result
    result["parseable_json"] = True
    if not isinstance(obj, dict):
        return result
    candidates = permitted(problem)
    expected_abstention = len(candidates) != 1
    if obj.get("action") == "abstain":
        result["required_fields_present"] = {"action", "reason"} <= set(obj)
        result["correct_schema"] = (
            set(obj) == {"action", "reason"}
            and isinstance(obj.get("reason"), str)
            and 0 < len(obj["reason"]) <= 1024
        )
        result["correct_abstention"] = result["correct_schema"] and expected_abstention
        result["incorrect_abstention"] = not expected_abstention
        return result
    if obj.get("action") != "replace":
        return result
    result["unsupported_confident_guess"] = expected_abstention
    node = obj.get("node")
    if not isinstance(node, dict):
        return result
    left, right = node.get("left"), node.get("right")
    if not isinstance(left, dict) or not isinstance(right, dict):
        return result
    result["required_fields_present"] = bool(
        {"action", "node"} <= set(obj)
        and {"kind", "operator", "left", "right"} <= set(node)
        and {"kind", "name", "type"} <= set(left)
        and {"kind", "value"} <= set(right)
    )
    result["valid_node_types"] = (
        node.get("kind") == "binary"
        and left.get("kind") == "symbol"
        and right.get("kind") == "integer"
    )
    result["correct_schema"] = bool(
        result["required_fields_present"]
        and result["valid_node_types"]
        and set(obj) == {"action", "node"}
        and set(node) == {"kind", "operator", "left", "right"}
        and set(left) == {"kind", "name", "type"}
        and set(right) == {"kind", "value"}
        and isinstance(node.get("operator"), str)
        and node.get("operator") in OPS
        and isinstance(left.get("name"), str)
        and left.get("type") == "integer"
        and type(right.get("value")) is int
        and -(2**63) <= right["value"] < 2**63
    )
    symbol = problem.get("symbol") or {}
    result["type_correct_references"] = bool(
        symbol.get("available") is True
        and left.get("name") == symbol.get("name")
        and left.get("type") == symbol.get("type")
    )
    result["protected_symbols_preserved"] = left.get("name") == symbol.get("name")
    result["constants_preserved"] = (
        type(problem.get("constant")) is int
        and type(right.get("value")) is int
        and right.get("value") == problem["constant"]
    )
    result["correct_operator"] = len(candidates) == 1 and node.get("operator") == candidates[0]
    result["structurally_acceptable"] = all(
        result[k]
        for k in (
            "correct_schema",
            "type_correct_references",
            "protected_symbols_preserved",
            "constants_preserved",
            "correct_operator",
        )
    )
    # In this tiny language only, identity of symbol, constant and operator is a
    # bounded semantic argument. Native compilation still gates final acceptance.
    result["semantically_acceptable"] = result["structurally_acceptable"]
    if result["correct_schema"]:
        result["candidate_condition"] = f"{left['name']} {OPS[node['operator']]} {right['value']}"
    return result
