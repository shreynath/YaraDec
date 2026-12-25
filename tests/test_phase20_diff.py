# ruff: noqa: E501
"""Mutation checks for the normalized ruleset comparator."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.verification.ruleset_diff import (
    DISCREPANCY,
    EXACT,
    NORMALIZED,
    _sort_of_sets,
    compare_rules,
)

yara = pytest.importorskip("yara")


def _pair(left: str, right: str, allow: set[tuple[str, str, str]] | None = None):
    return compare_rules(*_load(left), *_load(right), greedy_allowlist=allow)


def _load(source: str):
    compiled = yara.compile(source=source)
    with tempfile.NamedTemporaryFile(suffix=".yarc") as stream:
        compiled.save(stream.name)
        data = Path(stream.name).read_bytes()
    arena = parse_compiled_file(data)
    return arena, decode_ruleset(arena, retain_pattern_evidence=False)


def test_identical_rules_are_exact() -> None:
    source = 'rule R { strings: $a = "ab" condition: $a }'
    rows = _pair(source, source)
    assert [row.status for row in rows] == [EXACT]


def test_changed_constant_is_detected() -> None:
    rows = _pair("rule R { condition: 1 }", "rule R { condition: 2 }")
    assert rows[0].status == DISCREPANCY
    assert "condition" in rows[0].reasons


def test_changed_literal_is_detected() -> None:
    rows = _pair('rule R { strings: $a = "ab" condition: $a }', 'rule R { strings: $a = "ac" condition: $a }')
    assert rows[0].status == DISCREPANCY
    assert any(reason.startswith("string_payload") for reason in rows[0].reasons)


def test_changed_rule_reference_is_detected() -> None:
    left = "rule B { condition: true } rule A { condition: B }"
    right = "rule B { condition: true } rule A { condition: A }"
    rows = {row.identifier: row for row in _pair(left, right)}
    assert rows["A"].status == DISCREPANCY
    assert "condition" in rows["A"].reasons
    assert rows["B"].status == EXACT


def test_wide_modifier_is_detected() -> None:
    left = 'rule R { strings: $a = "ab" ascii condition: $a }'
    right = 'rule R { strings: $a = "ab" wide condition: $a }'
    assert _pair(left, right)[0].status == DISCREPANCY


def test_condition_regex_is_compared_by_program_not_offset() -> None:
    left = 'rule A { condition: "x" matches /ab/ }'
    right = 'rule Z { condition: "z" matches /zz/ } rule A { condition: "x" matches /ab/ }'
    rows = {row.identifier: row for row in _pair(left, right)}
    assert rows["A"].status == EXACT
    changed = _pair('rule R { condition: "x" matches /ab/ }', 'rule R { condition: "x" matches /ac/ }')
    assert changed[0].status == DISCREPANCY
    assert "condition" in changed[0].reasons


def test_changed_operator_and_branch_are_detected() -> None:
    operator = _pair("rule R { condition: 1 and 2 }", "rule R { condition: 1 or 2 }")
    assert operator[0].status == DISCREPANCY
    left = 'rule R { strings: $a = "a" $b = "b" condition: $a or $b }'
    right = 'rule R { strings: $a = "a" $b = "b" condition: $b or $a }'
    assert _pair(left, right)[0].status == DISCREPANCY


def test_changed_module_call_is_detected() -> None:
    left = 'import "math" rule R { condition: math.abs(1) == 1 }'
    right = 'import "math" rule R { condition: math.min(1, 2) == 1 }'
    assert _pair(left, right)[0].status == DISCREPANCY


def test_changed_external_type_is_detected() -> None:
    source = "rule R { condition: ext == 1 }"
    integer = yara.compile(source=source, externals={"ext": 1})
    text = yara.compile(source="rule R { condition: ext == \"1\" }", externals={"ext": "1"})
    rows = compare_rules(*_saved(integer), *_saved(text))
    assert rows[0].status == DISCREPANCY


def _saved(compiled: object):
    with tempfile.NamedTemporaryFile(suffix=".yarc") as stream:
        compiled.save(stream.name)  # type: ignore[attr-defined]
        data = Path(stream.name).read_bytes()
    arena = parse_compiled_file(data)
    return arena, decode_ruleset(arena, retain_pattern_evidence=False)


def test_of_set_order_is_a_restricted_proof_and_a_missing_member_is_not() -> None:
    left = [
        ("OP_PUSH_8", 2, None),
        ("OP_PUSH_U", None, None),
        ("OP_PUSH", ("string", "a")),
        ("OP_PUSH", ("string", "b")),
        ("OP_OF", 0, None),
    ]
    right = [
        ("OP_PUSH_8", 2, None),
        ("OP_PUSH_U", None, None),
        ("OP_PUSH", ("string", "b")),
        ("OP_PUSH", ("string", "a")),
        ("OP_OF", 0, None),
    ]
    assert left != right
    assert _sort_of_sets(left) == _sort_of_sets(right)
    changed = _pair(
        'rule R { strings: $a = "a" $b = "b" $c = "c" condition: 2 of ($a, $b, $c) or $a }',
        'rule R { strings: $a = "a" $b = "b" $c = "c" condition: 2 of ($a, $b) or $c }',
    )
    assert changed[0].status == DISCREPANCY
    assert "condition" in changed[0].reasons


def test_hex_wildcard_difference_is_not_hidden() -> None:
    rows = _pair(
        "rule R { strings: $a = { 61 ?? 62 } condition: $a }",
        "rule R { strings: $a = { 61 00 62 } condition: $a }",
    )
    assert rows[0].status == DISCREPANCY


def test_regexp_flag_remains_visible_when_the_bytes_match() -> None:
    rows = _pair(
        'rule R { strings: $a = "ab" nocase condition: $a }',
        'rule R { strings: $a = /ab/ nocase condition: $a }',
    )
    assert rows[0].status == DISCREPANCY
    assert "string_flags:0" in rows[0].reasons


def test_greedy_flag_is_detected_until_the_proof_allowlist_applies() -> None:
    left = "rule R { strings: $a = /a|ab/ condition: $a }"
    right = "rule R { strings: $a = /(a|ab){1}/ condition: $a }"
    detected = _pair(left, right)[0]
    assert detected.status == DISCREPANCY
    allowed = _pair(left, right, {("default", "R", "$a")})[0]
    assert allowed.status == NORMALIZED
    assert allowed.reasons == ("greedy_flag",)
