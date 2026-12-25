"""Schema, typed reference and abstention gates, including adversarial objects."""

import copy
import json

import pytest

from yaradec.verification.model_output import baseline, validate


def problem():
    return {
        "symbol": {"name": "filesize", "type": "integer", "available": True},
        "constant": 17,
        "operation": "integer_comparison",
        "allowed_operators": ["eq"],
        "forbidden_operators": [],
        "semantic_change_required": False,
    }


@pytest.mark.parametrize("text", ["{}", "[]", "null", "true", '{"action":"replace"}', "not-json"])
def test_json_is_not_schema_validity(text):
    report = validate(text, problem())
    assert not report["correct_schema"]
    assert not report["structurally_acceptable"]


@pytest.mark.parametrize(
    "path,value,field",
    [
        (("node", "right", "value"), True, "correct_schema"),
        (("node", "right", "value"), 18, "constants_preserved"),
        (("node", "left", "name"), "entrypoint", "protected_symbols_preserved"),
        (("node", "left", "type"), "string", "type_correct_references"),
        (("node", "operator"), "ne", "correct_operator"),
        (("node", "operator"), [], "correct_schema"),
        (("node", "kind"), "invented", "valid_node_types"),
    ],
)
def test_typed_mutations(path, value, field):
    output = baseline(problem())
    current = output
    for key in path[:-1]:
        current = current[key]
    current[path[-1]] = value
    report = validate(json.dumps(output), problem())
    assert not report[field]
    assert not report["structurally_acceptable"]


def test_abstention_requires_missing_justification():
    p = problem()
    assert validate(json.dumps(baseline(p)), p)["structurally_acceptable"]
    abstain = json.dumps({"action": "abstain", "reason": "uncertain"})
    assert validate(abstain, p)["incorrect_abstention"]
    p["allowed_operators"] = ["eq", "ne"]
    assert validate(abstain, p)["correct_abstention"]
    guessed = baseline(problem())
    checked = validate(json.dumps(guessed), p)
    assert checked["unsupported_confident_guess"]
    assert not checked["structurally_acceptable"]


def test_extra_fields_and_missing_fields_rejected():
    output = baseline(problem())
    extra = copy.deepcopy(output)
    extra["explanation"] = "fabricated"
    assert not validate(json.dumps(extra), problem())["correct_schema"]
    del output["node"]["left"]["type"]
    assert not validate(json.dumps(output), problem())["required_fields_present"]
