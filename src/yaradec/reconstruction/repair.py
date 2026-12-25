"""Fail-closed interface for narrowly scoped typed-IR repair proposals."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from yaradec.reconstruction.model_adapter import ollama_model_info

_ALLOWED_OPERATIONS = {"replace_hole", "wrap_node", "insert_typed_operand"}
_SCALAR_KINDS = {
    "int",
    "float",
    "float_cast",
    "bytes",
    "string",
    "loop_var",
    "object",
    "object_field",
    "object_index",
    "object_call",
}
_OPERATOR_KINDS = {
    "eq",
    "neq",
    "lt",
    "gt",
    "le",
    "ge",
    "and",
    "or",
    "not",
    "add",
    "sub",
    "mul",
    "div",
    "mod",
    "defined",
}


@dataclass(frozen=True)
class RepairTask:
    target_id: str
    objective: str
    allowed_operations: tuple[str, ...]
    allowed_node_kinds: tuple[str, ...]
    instructions: tuple[dict[str, object], ...]
    symbols: tuple[str, ...]
    protected_constants: tuple[object, ...]
    protected_operators: tuple[str, ...]
    splice_context_available: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "target_id": self.target_id,
            "objective": self.objective,
            "allowed_operations": list(self.allowed_operations),
            "allowed_node_kinds": list(self.allowed_node_kinds),
            "instructions": list(self.instructions),
            "symbols": list(self.symbols),
            "protected_constants": list(self.protected_constants),
            "protected_operators": list(self.protected_operators),
            "splice_context_available": self.splice_context_available,
        }


def repair_schema(task: RepairTask) -> dict[str, object]:
    return {
        "type": "object",
        "properties": {
            "operation": {"type": "string", "enum": list(task.allowed_operations)},
            "target_id": {"type": "string", "const": task.target_id},
            "node": {"$ref": "#/$defs/node"},
            "preserved_symbols": {
                "type": "array",
                "items": {"type": "string"},
                "uniqueItems": True,
            },
            "explanation": {"type": "string"},
        },
        "required": ["operation", "target_id", "node", "preserved_symbols", "explanation"],
        "additionalProperties": False,
        "$defs": {
            "node": {
                "type": "object",
                "properties": {
                    "kind": {"type": "string", "enum": list(task.allowed_node_kinds)},
                    "value": {},
                    "args": {"type": "array", "items": {"$ref": "#/$defs/node"}},
                },
                "required": ["kind", "value", "args"],
                "additionalProperties": False,
            }
        },
    }


def validate_typed_patch(task: RepairTask, patch: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if patch.get("operation") not in task.allowed_operations:
        errors.append("operation is not allowed")
    if patch.get("target_id") != task.target_id:
        errors.append("target_id does not match the unresolved location")
    node = patch.get("node")
    if not isinstance(node, dict):
        errors.append("node is missing or is not an object")
        return errors
    seen_kinds: set[str] = set()
    seen_values: set[object] = set()
    _validate_node(node, set(task.allowed_node_kinds), seen_kinds, seen_values, errors)
    preserved = patch.get("preserved_symbols")
    if not isinstance(preserved, list) or any(not isinstance(item, str) for item in preserved):
        errors.append("preserved_symbols must be a string array")
    elif not set(task.symbols).issubset(set(preserved)):
        errors.append("one or more protected symbols were not preserved")
    for constant in task.protected_constants:
        if constant not in seen_values:
            errors.append(f"protected constant {constant!r} is absent from the proposed subtree")
    for operator in task.protected_operators:
        if operator not in seen_kinds:
            errors.append(f"protected operator {operator!r} is absent from the proposed subtree")
    if not task.splice_context_available:
        errors.append("no verified deterministic IR splice context is available")
    return errors


def evaluate_repair_eligibility(
    unresolved_path: Path,
    output_path: Path,
    *,
    model: str,
) -> dict[str, object]:
    cases = [json.loads(line) for line in unresolved_path.read_text().splitlines() if line]
    model_info = ollama_model_info(model)
    records = []
    for case in cases:
        unresolved_class = str(case["unresolved_class"])
        if unresolved_class.startswith("C_"):
            disposition = "rejected_pre_model_information_lost"
            reason = "original pattern spelling is not present in the compiled representation"
        elif unresolved_class.startswith("D_") or unresolved_class.startswith("E_"):
            disposition = "rejected_pre_model_unrepresentable"
            reason = "no verified typed-IR splice location is available"
        else:
            disposition = "rejected_pre_model_missing_splice_context"
            reason = "partial IR does not yet expose a verifiable subtree replacement point"
        records.append(
            {
                "id": case["id"],
                "rule": case.get("rule"),
                "unresolved_class": unresolved_class,
                "disposition": disposition,
                "reason": reason,
                "model_invoked": False,
                "accepted_improvement": False,
                "harmful_change": False,
                "provisional": False,
            }
        )
    with output_path.open("w", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
    dispositions: dict[str, int] = {}
    for record in records:
        key = str(record["disposition"])
        dispositions[key] = dispositions.get(key, 0) + 1
    return {
        "model": model_info,
        "schema_version": 1,
        "prompt_version": "typed-ir-repair-v1",
        "cases": len(records),
        "model_invocations": 0,
        "accepted_improvements": 0,
        "harmful_changes": 0,
        "provisional": 0,
        "dispositions": dispositions,
        "training_performed": False,
        "finding": (
            "No current unresolved case has both recoverable information and a verified partial-IR "
            "splice point; invoking a model would be unverifiable."
        ),
        "records": str(output_path),
    }


def _validate_node(
    node: dict[str, Any],
    allowed: set[str],
    seen_kinds: set[str],
    seen_values: set[object],
    errors: list[str],
) -> None:
    if set(node) != {"kind", "value", "args"}:
        errors.append("node contains missing or additional fields")
    kind = node.get("kind")
    if not isinstance(kind, str) or kind not in allowed:
        errors.append(f"node kind {kind!r} is not allowed")
    else:
        seen_kinds.add(kind)
    value = node.get("value")
    if isinstance(value, (str, int, float, bytes, type(None))):
        seen_values.add(value)
    args = node.get("args")
    if not isinstance(args, list):
        errors.append("node args must be an array")
        return
    for child in args:
        if not isinstance(child, dict):
            errors.append("child node is not an object")
        else:
            _validate_node(child, allowed, seen_kinds, seen_values, errors)


def default_repair_task(target_id: str) -> RepairTask:
    return RepairTask(
        target_id=target_id,
        objective="replace exactly one unresolved typed-IR hole",
        allowed_operations=("replace_hole",),
        allowed_node_kinds=tuple(sorted(_SCALAR_KINDS | _OPERATOR_KINDS)),
        instructions=(),
        symbols=(),
        protected_constants=(),
        protected_operators=(),
        splice_context_available=False,
    )
