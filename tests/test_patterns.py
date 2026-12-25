from __future__ import annotations

import struct
import tempfile
from pathlib import Path

import pytest

from tests.helpers import arena_file
from yaradec.binary.format import AC_STATE_MATCHES_POOL, RE_CODE, STRINGS
from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.patterns.decoder import pattern_opcode_inventory, pattern_program_refs
from yaradec.pipeline import recover_bytes
from yaradec.verification.compare import compare_sources, corpus_for

yara = pytest.importorskip("yara")


def compile_source(source: str) -> bytes:
    with tempfile.NamedTemporaryFile(suffix=".yarc") as stream:
        yara.compile(source=source).save(stream.name)
        return Path(stream.name).read_bytes()


def test_restricted_hex_and_regex_programs_recover() -> None:
    source = (Path(__file__).parent / "fixtures" / "patterns_restricted.yar").read_text()
    recovery = recover_bytes(compile_source(source))
    assert recovery.complete
    recovered = recovery.source()
    assert "$wild = { 4D 5A ?? 00 }" in recovered
    assert "$masked = { 4D 5A A? ?F }" in recovered
    assert "$gap = { 4D 5A [2-4] 50 45 }" in recovered
    assert "$internal_atom = { 49 89 E0 48 83 F8 30" in recovered
    assert "$backward_gap = { 11 22 [2-4] 49 89 E0 48 83 F8 30" in recovered
    assert "$chain = { 01 02 03 04 [200-300] 05 06 07 08 }" in recovered
    assert recovered.count("$chain =") == 1
    assert "$unbounded_chain = { 10 20 30 40 [201-] 50 60 70 80 }" in recovered
    assert recovered.count("$unbounded_chain =") == 1
    assert "$class = /[0-9A-F][0-9A-F]/" in recovered
    assert "$alt = /(cat|dog)/" in recovered
    assert "$anchor = /^MZ/" in recovered
    assert "$nested_alt = /pre(a|b(c|d))post/" in recovered
    assert "$star = /ab(cd)*ef/" in recovered
    assert "$plus = /x(yz)+q/" in recovered
    assert "$optional = /foo(bar)?baz/" in recovered
    samples = [
        b"",
        b"MZ\x90\x00",
        b"MZx\x00",
        b"MZ\xaf\x1f",
        b"MZxxPE",
        b"malware",
        b"abxc",
        b"AF",
        b"dog",
        b"xxMZ",
        b"MZ",
        b"preacpost",
        b"prebdpost",
        b"abef",
        b"abcdcdef",
        b"xyzq",
        b"xyzyzq",
        b"foobaz",
        b"foobarbaz",
    ]
    report = compare_sources(source, recovered, samples)
    assert report.compile_error is None
    assert report.disagreements == []


def test_pattern_program_metadata_is_exposed() -> None:
    source = (Path(__file__).parent / "fixtures" / "patterns_restricted.yar").read_text()
    ruleset = decode_ruleset(parse_compiled_file(compile_source(source)))
    by_name = {(item.rule_index, item.identifier): item for item in ruleset.strings}
    masked = by_name[(0, "$masked")]
    assert masked.source_pattern == "{ 4D 5A A? ?F }"
    assert any(item["name"] == "MASKED_LITERAL" for item in masked.pattern_instructions)
    alternative = by_name[(1, "$alt")]
    assert alternative.source_pattern == "/(cat|dog)/"
    assert alternative.pattern_instructions[0]["name"] == "SPLIT_A"


def test_pattern_directed_corpus_contains_matching_and_anchor_negative_samples() -> None:
    source = (Path(__file__).parent / "fixtures" / "patterns_restricted.yar").read_text()
    recovery = recover_bytes(compile_source(source))
    samples = [
        sample
        for outcome in recovery.outcomes
        for sample in corpus_for(outcome.rule.strings, outcome.condition)
    ]
    assert b"MZ\x00\x00" in samples
    assert b"MZ\xaf\xff" in samples
    assert b"MZGGPE" in samples
    assert b"cat" in samples and b"dog" in samples
    assert b"MZ" in samples and b"XMZ" in samples


def test_atom_inside_an_alternation_expands_across_a_code_gap() -> None:
    # Forward code for /Start|Stop/, prefixed by a one-byte program and a
    # four-byte non-instruction gap. The AC pointer names the first literal
    # of "Start", not the split that enters both alternatives.
    start_stop = bytes.fromhex(
        "c0001100a253a274a261a272a274c20b00a253a274a26fa270ad"
    )
    prefix = bytes.fromhex("a261ad") + b"\x00\x00\x00\x00"
    code = prefix + start_stop
    literal_s = len(prefix) + 4
    pool = bytearray(40)
    pool[0:8] = struct.pack("<II", STRINGS, 0)
    pool[8:16] = struct.pack("<II", RE_CODE, literal_s)
    pool[16:32] = b"\xff" * 16
    sections = [b""] * 12
    sections[RE_CODE] = code
    sections[AC_STATE_MATCHES_POOL] = bytes(pool)
    sections[11] = struct.pack("<III", 0, 0, 0)
    arena = parse_compiled_file(arena_file(sections))
    forward, backward = pattern_program_refs(arena)[0]
    assert forward == len(prefix)
    assert backward is None
    from yaradec.patterns.decoder import recover_referenced_pattern

    source, _, _, _ = recover_referenced_pattern(
        arena, forward, backward, kind="regex", include_evidence=False
    )
    assert source == "/(Start|Stop)/"


def test_condition_regex_quantifier_is_rendered() -> None:
    source = 'rule r { condition: "aaa" matches /a{1,3}/ }\n'
    recovery = recover_bytes(compile_source(source))
    assert recovery.complete
    assert "{1,3}" in recovery.source()
    report = compare_sources(source, recovery.source(), [b"a", b"aa", b"aaa", b"aaaa"])
    assert report.compile_error is None
    assert report.disagreements == []


def test_pattern_opcode_inventory_is_complete_and_statused() -> None:
    inventory = pattern_opcode_inventory()
    assert len(inventory) == 26
    by_name = {str(item["name"]): item for item in inventory}
    assert by_name["LITERAL"]["status"] == "reconstructed_linear"
    assert by_name["SPLIT_A"]["status"] == "reconstructed_structured_graph"
    assert by_name["REPEAT_START_GREEDY"]["status"] == "reconstructed_structured_graph"
    assert all(item["tests"] == ["tests/test_patterns.py"] for item in inventory)


@pytest.mark.parametrize(
    ("declaration", "modifier"),
    [
        ('"hello" xor', "xor"),
        ('"hello" xor(7)', "xor(7)"),
        ('"hello" xor(1-3)', "xor(1-3)"),
        ('"hello" xor(2-4)', "xor(2-4)"),
        ('"hello" wide xor(1-3)', "xor(1-3)"),
        ('"aaaaaa" xor(5-8)', "xor(5-8)"),
    ],
)
def test_xor_range_is_inverted_from_complete_atom_evidence(
    declaration: str, modifier: str
) -> None:
    source = f"rule R {{ strings: $a = {declaration} condition: $a }}"
    recovery = recover_bytes(compile_source(source))
    assert recovery.complete
    record = recovery.ruleset.strings[0]
    assert modifier in record.modifiers
    samples = [b"hello", bytes(value ^ 1 for value in b"hello"), b"ordinary"]
    report = compare_sources(source, recovery.source(), samples)
    assert report.compile_error is None
    assert report.disagreements == []


@pytest.mark.parametrize(
    "pattern",
    [
        r"/[0-9a-z]{5,30}/",
        r"/(\xc6E.{2}){25}/",
        r"/[\/a]{2,4}/",
    ],
)
def test_bounded_repeat_canonicalization_is_idempotent(pattern: str) -> None:
    source = f"rule R {{ strings: $a = {pattern} condition: $a }}"
    first = recover_bytes(compile_source(source))
    second = recover_bytes(compile_source(first.source()))

    assert first.complete and second.complete
    assert first.ruleset.strings[0].source_pattern == second.ruleset.strings[0].source_pattern
