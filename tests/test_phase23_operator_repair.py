"""Independent logical counterexamples for the semantic gate."""

import copy
import json

import pytest

from yaradec.verification.operator_repair import deterministic, justified, score


def problem():
    return {
        "subject": {"name": "filesize", "type": "integer"},
        "constant": 31,
        "opcode": 102,
        "observations": [{"input": 30, "result": True}, {"input": 31, "result": False}],
        "reconstruction_scope": "typed_operator",
        "must_change_semantics": False,
    }


def test_known_operator_and_observations_must_agree():
    p = problem()
    assert justified(p) == ["lt"]
    p["observations"][1]["result"] = True
    assert justified(p) == []
    assert deterministic(p) == {"action": "abstain"}


def test_ambiguous_operator_is_not_guessed():
    p = problem()
    p["opcode"] = None
    p["observations"] = [{"input": 30, "result": True}]
    assert set(justified(p)) == {"lt", "le", "ne"}
    assert score('{"action":"repair","operator":"lt"}', p)["unsupported_guess"]
    assert not score('{"action":"repair","operator":"lt"}', p)["semantic_gate"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("constant", None),
        ("constant", True),
        ("constant", 2**63),
        ("opcode", 243),
        ("opcode", True),
        ("subject", None),
        ("subject", {"name": "filesize", "type": None}),
        ("reconstruction_scope", "original_source_spelling"),
        ("must_change_semantics", True),
    ],
)
def test_impossible_or_unsupported_evidence_abstains(field, value):
    p = copy.deepcopy(problem())
    p[field] = value
    assert deterministic(p) == {"action": "abstain"}
    assert score('{"action":"abstain"}', p)["correct_abstention"]


def test_syntax_compliance_is_not_semantic_success():
    p = problem()
    result = score('{"action":"repair","operator":"ge"}', p)
    assert result["raw_json"] and result["schema_valid"] and result["type_correct"]
    assert result["symbols_preserved"] and result["constants_preserved"]
    assert not result["semantic_gate"]
    assert score(json.dumps(deterministic(p)), p)["semantic_gate"]
    assert score('{"action":"abstain"}', p)["false_abstention"]
