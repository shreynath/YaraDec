from tests.helpers import empty_compiler_file
from yaradec.evaluation.external import _without_origins
from yaradec.pipeline import recover_bytes


def test_zero_rule_arena_is_an_explicit_empty_artifact() -> None:
    recovery = recover_bytes(empty_compiler_file())

    assert recovery.empty_artifact is not None
    assert recovery.empty_artifact.num_rules == 0
    assert recovery.empty_artifact.namespaces == ()
    assert recovery.empty_artifact.imports == ()
    assert recovery.empty_artifact.externals == ()
    assert recovery.empty_artifact.opcodes == ()
    assert recovery.outcomes == []
    assert recovery.complete is False
    assert recovery.source() == ""


def test_semantic_normalization_excludes_diagnostic_provenance() -> None:
    left = {
        "kind": "object_call",
        "origin": 10,
        "value": {"arguments_format": "iif", "operand_provenance": [1, 2, 3]},
    }
    right = {
        "kind": "object_call",
        "origin": 20,
        "value": {"arguments_format": "iif", "operand_provenance": [7, 8, 9]},
    }

    assert _without_origins(left) == _without_origins(right)
