"""The GREEDY_REGEXP flag selects a length only when two matches share an offset."""

from __future__ import annotations

import yara

from yaradec.verification.compare import compare_match_observables


def _lengths(source: str, sample: bytes) -> list[tuple[int, int]]:
    compiled = yara.compile(source=source)
    found = []
    for match in compiled.match(data=sample):
        for string in match.strings:
            found.extend((item.offset, item.matched_length) for item in string.instances)
    return sorted(found)


def test_shared_offset_alternation_changes_length_when_the_flag_is_set() -> None:
    plain = "rule R { strings: $a = /a|ab/ condition: $a }"
    greedy = "rule R { strings: $a = /(a|ab){1}/ condition: $a }"
    assert _lengths(plain, b"ab") == [(0, 1)]
    assert _lengths(greedy, b"ab") == [(0, 2)]
    report = compare_match_observables(plain, greedy, [b"ab"])
    assert report.agreed == 0
    assert len(report.disagreements) == 1


def test_fixed_length_pattern_keeps_its_length_when_the_flag_is_set() -> None:
    plain = "rule R { strings: $a = /ab/ condition: $a }"
    greedy = "rule R { strings: $a = /(ab){1}/ condition: $a }"
    assert _lengths(plain, b"ab") == [(0, 2)]
    assert _lengths(greedy, b"ab") == [(0, 2)]
    wide = "rule R { strings: $a = /ab/ ascii wide condition: $a }"
    wide_greedy = "rule R { strings: $a = /(ab){1}/ ascii wide condition: $a }"
    assert _lengths(wide, b"ab") == _lengths(wide_greedy, b"ab")
    assert _lengths(wide, b"a\x00b\x00") == _lengths(wide_greedy, b"a\x00b\x00")


def test_ascii_and_wide_can_share_an_offset_for_a_single_character() -> None:
    plain = "rule R { strings: $a = /a/ ascii wide condition: $a }"
    greedy = "rule R { strings: $a = /(a){1}/ ascii wide condition: $a }"
    assert _lengths(plain, b"a\x00") == [(0, 1)]
    assert _lengths(greedy, b"a\x00") == [(0, 2)]
