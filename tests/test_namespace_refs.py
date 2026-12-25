"""Duplicate rule names bind through the compiled rule index, not a global name."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import disassemble

yara = pytest.importorskip("yara")


def _save(sources: dict[str, str]) -> bytes:
    rules = yara.compile(sources=sources)
    with tempfile.NamedTemporaryFile(suffix=".yarc") as stream:
        rules.save(stream.name)
        return Path(stream.name).read_bytes()


def test_same_rule_name_in_another_namespace_stays_local() -> None:
    data = _save(
        {
            "alpha.yar": (
                "rule shared { condition: true }\n"
                "rule uses_shared { condition: shared }\n"
            ),
            "beta.yar": "rule shared { condition: false }\n",
        }
    )
    arena = parse_compiled_file(data)
    ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
    by_index = {rule.index: rule for rule in ruleset.rules}
    current = None
    bindings = []
    for item in disassemble(arena):
        if item.name == "OP_INIT_RULE":
            current = item.rule_index
        elif item.name == "OP_PUSH_RULE" and item.rule_index is not None and current is not None:
            bindings.append((by_index[current], by_index[item.rule_index]))
    uses = [pair for pair in bindings if pair[0].identifier == "uses_shared"]
    assert len(uses) == 1
    source, target = uses[0]
    assert source.namespace == "alpha.yar"
    assert target.namespace == "alpha.yar"
    assert target.identifier == "shared"
    assert target.index != next(
        rule.index for rule in ruleset.rules if rule.namespace == "beta.yar"
    )
