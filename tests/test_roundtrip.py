"""Round trips through libyara 4.5.4, whose arena version and exec.h match v4.5.8."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from yaradec.pipeline import recover_bytes
from yaradec.verification.compare import compare_sources, corpus_for, minimize_counterexample

yara = pytest.importorskip("yara") if importlib.util.find_spec("yara") is not None else None
if yara is None:
    pytest.skip("yara-python is not installed", allow_module_level=True)


def _compile(source: str) -> bytes:
    rules = yara.compile(source=source)
    path = __import__("tempfile").NamedTemporaryFile(suffix=".yarc", delete=False)
    path.close()
    rules.save(path.name)
    data = open(path.name, "rb").read()
    __import__("os").unlink(path.name)
    return data


def _recovered(source: str) -> str:
    recovery = recover_bytes(_compile(source))
    assert recovery.complete, [(item.rule.identifier, item.reason) for item in recovery.outcomes]
    text = recovery.source()
    assert text
    return text


def test_true_rule_round_trip() -> None:
    source = "rule A { condition: true }\n"
    recovered = _recovered(source)
    assert "condition:" in recovered
    assert "true" in recovered
    report = compare_sources(source, recovered, [b"", b"abc"])
    assert report.compile_error is None
    assert report.disagreements == []
    assert report.rate == 1


def test_uint32_and_filesize_and_set() -> None:
    source = """
rule Suspicious_File {
    strings:
        $a = "powershell" nocase
        $b = "cmd.exe"
        $c = "DownloadString"
    condition:
        uint32(0) == 0x464C457F and filesize < 64 and 2 of ($a, $b, $c)
}
"""
    recovered = _recovered(source)
    assert "uint32(0)" in recovered
    assert "1179403647" in recovered
    assert "filesize < 64" in recovered
    assert "2 of ($a, $b, $c)" in recovered
    samples = corpus_for(recover_bytes(_compile(source)).ruleset.rules[0].strings, None)
    samples.append(b"\x7fELF" + b"powershell" + b"cmd.exe")
    samples.append(b"\x7fELFpowershell")
    samples.append(b"powershell cmd.exe")
    report = compare_sources(source, recovered, samples)
    assert report.compile_error is None, report.compile_error
    assert report.disagreements == []


def test_nested_boolean_parentheses() -> None:
    source = """
rule Nest {
    strings:
        $a = "aa"
        $b = "bb"
        $c = "cc"
    condition:
        $a and ($b or $c)
}
"""
    recovered = _recovered(source)
    assert "$a and ($b or $c)" in recovered
    samples = [b"", b"aa", b"aabb", b"aacc", b"bbcc", b"aabbcc"]
    report = compare_sources(source, recovered, samples)
    assert report.disagreements == []


def test_string_count_and_not() -> None:
    source = """
rule Count {
    strings:
        $a = "aa"
    condition:
        #a > 1 and not $a at 0
}
"""
    recovered = _recovered(source)
    report = compare_sources(source, recovered, [b"", b"aa", b"aaaa", b"xxaaaa", b"a"])
    assert report.compile_error is None, recovered
    assert report.disagreements == []


def test_equivalent_forms_share_condition_bytecode() -> None:
    explicit = """
rule Same {
    strings:
        $a = "one"
        $b = "two"
        $c = "three"
    condition:
        2 of ($a, $b, $c)
}
"""
    them = """
rule Same {
    strings:
        $a = "one"
        $b = "two"
        $c = "three"
    condition:
        2 of them
}
"""
    units_a = """
rule Units { condition: filesize < 2KB }
"""
    units_b = """
rule Units { condition: filesize < 2048 }
"""
    left = recover_bytes(_compile(explicit))
    right = recover_bytes(_compile(them))
    assert left.arena.section(6).data == right.arena.section(6).data
    assert recover_bytes(_compile(units_a)).arena.section(6).data == recover_bytes(
        _compile(units_b)
    ).arena.section(6).data


def test_metadata_and_tags() -> None:
    source = """
rule Looks_Like_Bash : tag1 {
    meta:
        author = "onboarding"
        score = 1
        ready = true
    strings:
        $banner = "GNU bash"
    condition:
        $banner
}
"""
    recovery = recover_bytes(_compile(source))
    rule = recovery.ruleset.rules[0]
    assert rule.identifier == "Looks_Like_Bash"
    assert rule.tags == ["tag1"]
    assert rule.metas[0].text == "onboarding"
    assert rule.metas[1].integer == 1
    assert rule.metas[2].boolean is True
    assert rule.strings[0].payload == b"GNU bash"
    assert recovery.complete
    recovered = recovery.source()
    assert 'author = "onboarding"' in recovered
    assert "score = 1" in recovered
    assert "ready = true" in recovered


def test_literal_regex_preserves_pattern_kind() -> None:
    source = """
rule Regex {
    strings:
        $a = /abc/
    condition:
        $a
}
"""
    recovery = recover_bytes(_compile(source))
    assert recovery.complete is True
    assert "$a = /abc/" in recovery.source()
    assert '$a = "abc"' not in recovery.source()
    assert recovery.outcomes[0].rule.strings[0].source_pattern == "/abc/"


def test_import_and_module_field() -> None:
    source = """
import "math"
rule Value {
    condition:
        math.entropy(0, filesize) >= 0
}
"""
    recovery = recover_bytes(_compile(source))
    assert recovery.complete is True
    assert "math.entropy(0, filesize) >= 0" in recovery.source()


def test_module_calls_and_indexed_object_lookups() -> None:
    source = (Path(__file__).parent / "fixtures" / "module_operations.yar").read_text()
    recovered = _recovered(source)
    assert "math.entropy(0, filesize) >= 0.0" in recovered
    assert "math.deviation(0, filesize, 89.0) >= 0.0" in recovered
    assert 'math.deviation("YWJj", 89.0) >= 0.0' in recovered
    assert 'pe.sections[0].name == ".text"' in recovered
    assert 'pe.version_info["CompanyName"] == "Example"' in recovered
    samples = [b"", b"hello", b"MZ" + b"\x00" * 126]
    report = compare_sources(source, recovered, samples)
    assert report.compile_error is None, recovered
    assert report.disagreements == []


def test_integer_to_double_conversion_is_numeric_not_bit_reinterpretation() -> None:
    source = """
import "math"
rule Float_Threshold {
    condition:
        math.entropy(0, filesize) > 7
}
"""
    recovery = recover_bytes(_compile(source))
    assert recovery.complete
    assert "math.entropy(0, filesize) > 7" in recovery.source()


def test_iteration_forms_and_nested_boolean() -> None:
    source = (Path(__file__).parent / "fixtures" / "iterations.yar").read_text()
    recovered = _recovered(source)
    assert "for any i in (0..3)" in recovered
    assert "for all i in (0, 2, 4)" in recovered
    assert "for any of ($a, $b)" in recovered
    assert "for all of ($x1, $x2)" in recovered
    assert 'for any s in ("alpha", "beta")' in recovered
    assert "filesize < 16 and for any i in (0..2)" in recovered
    samples = [
        b"",
        b"A",
        b"BBBBB",
        b"\x01\x00\x01\x00\x01",
        b"alpha",
        b"beta",
        b"alpha beta",
        b"one two",
        b"one one two two",
        b"CCC",
        b"ABC",
        b"X" * 16,
    ]
    report = compare_sources(source, recovered, samples)
    assert report.compile_error is None, recovered
    assert report.disagreements == []


def test_nested_sequential_and_object_iterations() -> None:
    source = (Path(__file__).parent / "fixtures" / "advanced_iterations.yar").read_text()
    recovered = _recovered(source)
    assert "for any i in (0..2) : (for all j in (0..1)" in recovered
    assert recovered.count("for any i in") == 3
    assert "for any item in pe.sections" in recovered
    assert "for any key, value in pe.version_info" in recovered
    samples = [
        b"",
        b"A",
        b"AAAA",
        b"AABB",
        b"MZ" + b"\x00" * 126,
    ]
    report = compare_sources(source, recovered, samples)
    assert report.compile_error is None, recovered
    assert report.disagreements == []


def test_anonymous_string_set_is_not_duplicated() -> None:
    source = """
rule Anonymous_Set {
    strings:
        $ = "alpha"
        $ = "beta"
        $ = "gamma"
    condition:
        2 of them
}
"""
    recovered = _recovered(source)
    assert "2 of them" in recovered
    assert "($, $, $)" not in recovered
    report = compare_sources(source, recovered, [b"", b"alpha", b"alpha beta"])
    assert report.compile_error is None
    assert report.disagreements == []


def test_mixed_anonymous_string_set_is_collapsed_once() -> None:
    source = """
rule Mixed_Anonymous_Set {
    strings:
        $ = "alpha"
        $ = "beta"
        $ = "gamma"
        $named = "delta"
    condition:
        2 of ($*) or $named
}
"""
    recovered = _recovered(source)
    assert "2 of ($, $named)" in recovered
    report = compare_sources(source, recovered, [b"", b"alpha beta", b"delta"])
    assert report.compile_error is None
    assert report.disagreements == []


def test_counterexample_minimization_preserves_disagreement() -> None:
    original = 'rule A { strings: $a = "needle" condition: $a at 7 }'
    changed = 'rule A { strings: $a = "needle" condition: $a at 8 }'
    sample = b"prefix-needle-unrelated-tail"
    minimized = minimize_counterexample(original, changed, sample)
    assert len(minimized) < len(sample)
    assert compare_sources(original, changed, [minimized]).disagreements
