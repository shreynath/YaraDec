"""Coverage inventory regression tests."""

from __future__ import annotations

from yaradec.analysis.coverage import opcode_inventory
from yaradec.disassembler.opcodes import OPCODES


def test_inventory_covers_every_decoded_opcode() -> None:
    inventory = opcode_inventory()
    decoded = {item["code"] for item in inventory if item["decoder"]}
    assert decoded == set(OPCODES)
    assert len({item["code"] for item in inventory}) == len(inventory)


def test_inventory_is_explicit_about_unsupported_control_flow() -> None:
    by_name = {item["name"]: item for item in opcode_inventory()}
    assert by_name["OP_ITER_START_INT_RANGE"]["status"] == "pattern_reconstructed"
    assert by_name["OP_JTRUE_P"]["status"] == "pattern_reconstructed"
    assert by_name["OP_JFALSE_P"]["status"] == "decoded_only"
    assert by_name["OP_CALL"]["status"] == "reconstructed"
    assert by_name["OP_INDEX_ARRAY"]["status"] == "reconstructed"
    assert by_name["OP_LOOKUP_DICT"]["status"] == "reconstructed"
    assert by_name["OP_STR_TO_BOOL"]["status"] == "reconstructed"
    assert by_name["OP_MATCHES"]["status"] == "reconstructed"
    assert by_name["OP_OF_FOUND_IN"]["status"] == "reconstructed"
    assert by_name["OP_OF_FOUND_AT"]["status"] == "reconstructed"
    assert by_name["OP_JUNDEF"]["status"] == "declared_unused"
