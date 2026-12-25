from __future__ import annotations

from yaradec.reconstruction.repair import RepairTask, repair_schema, validate_typed_patch


def test_typed_repair_rejects_changed_protected_facts() -> None:
    task = RepairTask(
        target_id="rule:12",
        objective="repair comparison",
        allowed_operations=("replace_hole",),
        allowed_node_kinds=("eq", "int", "object"),
        instructions=(),
        symbols=("pe.number_of_sections",),
        protected_constants=(7,),
        protected_operators=("eq",),
        splice_context_available=True,
    )
    patch = {
        "operation": "replace_hole",
        "target_id": "rule:12",
        "node": {
            "kind": "eq",
            "value": None,
            "args": [
                {"kind": "object", "value": "pe.number_of_sections", "args": []},
                {"kind": "int", "value": 8, "args": []},
            ],
        },
        "preserved_symbols": [],
        "explanation": "candidate",
    }
    errors = validate_typed_patch(task, patch)
    assert "one or more protected symbols were not preserved" in errors
    assert "protected constant 7 is absent from the proposed subtree" in errors
    assert repair_schema(task)["additionalProperties"] is False


def test_typed_repair_accepts_preserved_typed_subtree() -> None:
    task = RepairTask(
        target_id="rule:12",
        objective="repair comparison",
        allowed_operations=("replace_hole",),
        allowed_node_kinds=("eq", "int", "object"),
        instructions=(),
        symbols=("pe.number_of_sections",),
        protected_constants=(7,),
        protected_operators=("eq",),
        splice_context_available=True,
    )
    patch = {
        "operation": "replace_hole",
        "target_id": "rule:12",
        "node": {
            "kind": "eq",
            "value": None,
            "args": [
                {"kind": "object", "value": "pe.number_of_sections", "args": []},
                {"kind": "int", "value": 7, "args": []},
            ],
        },
        "preserved_symbols": ["pe.number_of_sections"],
        "explanation": "candidate",
    }
    assert validate_typed_patch(task, patch) == []
