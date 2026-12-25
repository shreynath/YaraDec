"""Bounded witnesses and compiler-shape controls for the three discrepancy families."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

OUT = Path("build/phase20_1")


def main():
    samples = OUT / "samples"
    samples.mkdir(exist_ok=True)
    rows = []

    def add(name, data, coverage):
        path = samples / (name + ".bin")
        path.write_bytes(data)
        rows.append(
            dict(
                name=name,
                path=str(path),
                bytes=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                coverage=coverage,
            )
        )

    def wide(data):
        return b"".join(bytes((x, 0)) for x in data)

    add("empty", b"", "empty boundary")
    # All bounded repetition counts, plus both adjacent failures, two alignments,
    # both encodings; separate records inside one bounded sample per count.
    for n in range(55):
        s = b"\\" + b"u" * n + b"00"
        add(
            f"jsp-count-{n:02}",
            s + b"X" + wide(s) + b"X" + b"QQQ" + s + b"X",
            f"JSP count {n}; ASCII, wide, shifted origin, repeated occurrence",
        )
    add(
        "jsp-near",
        b"\\uu0X\\uu00more\\uuu00\\u00\\uu01\\uuu\n00\\uu00",
        "prefix/suffix mutations; early termination; continuation; adjacent candidates",
    )
    add("jsp-rule-count", b"X".join([b"\\uu00"] * 21), "#jstring21 >20 positive rule decision")
    prefix = "VS_VERSION_INFO".encode("utf-16le")[:-1]
    for n in range(9):
        for branch in (0, 1):
            tail = b"ab\x11\x00wxyz" if branch == 0 else b"\x00\x00\x12\x00\x00\x00\x00\x00"
            s = prefix + b"\0" * n + bytes.fromhex("bd04effe") + b"ABCD" + tail
            add(
                f"hp-count-{n}-branch-{branch}",
                s + b"X" + s,
                f"HP backwards NUL count {n}; branch {branch}; boundary and shifted repeat",
            )
    good = prefix + b"\0" * 2 + bytes.fromhex("bd04effe") + b"ABCDab\x11\x00wxyz"
    add("hp-near", b"X".join([good[:i] for i in range(len(good))]), "all truncation lengths")
    add("hp-invalid-version", good[:-6] + b"\x13" + good[-5:], "reject version class beyond 0x12")
    # All 256 case permutations exercise the NO_CASE atom fanout and verifier.
    payload = b"payloads"
    variants = [
        bytes(c - 32 if mask >> i & 1 else c for i, c in enumerate(payload)) for mask in range(256)
    ]
    add("watchdog-case", b"X".join(variants), "all 256 ASCII case permutations, 256 occurrences")
    add(
        "watchdog-repeat",
        payload * 4 + b"X" + payload + b"\0" + payload,
        "adjacent repeats and distinct offsets; payload has no proper self-overlap",
    )
    add(
        "watchdog-near",
        b"X".join(payload[:i] + bytes([payload[i] ^ 1]) + payload[i + 1 :] for i in range(8)),
        "one-byte mutation at every position",
    )
    add("watchdog-truncated", b"X".join(payload[:i] for i in range(8)), "all proper prefixes")
    add("watchdog-wide", wide(payload), "encoded variant; no wide modifier")
    add(
        "watchdog-boundaries",
        b"X".join(b"Q" * i + payload for i in range(9)),
        "offsets and alignments 0..8",
    )
    (OUT / "witness-manifest.json").write_text(json.dumps(rows, indent=2) + "\n")
    ledger = json.loads((OUT / "five-rule-ledger.json").read_text())
    hp = ledger[1]["candidate"]["source_pattern"]
    hp_orig = hp.replace(r"O\x00{2,6}", r"O\x00\x00\x00{0,4}")
    patterns = {
        "jsp_original": r"/\\uu{1,51}00/ ascii wide",
        "jsp_candidate": r"/\\u{2,52}00/ ascii wide",
        "hp_original": hp_orig,
        "hp_candidate": hp,
        "watchdog_original": r"/payloads{1}?/ nocase",
        "watchdog_candidate": r"/payloads/ nocase",
        "prefix_extra": r"/X\\uu{1,51}00/",
        "bound_lower": r"/\\u{3,52}00/",
        "bound_upper": r"/\\u{2,53}00/",
        "ungreedy": r"/\\u{2,52}?00/",
        "optional": r"/\\(u)?u{1,51}00/",
        "branch_a": r"/\\(uu|u)u{1,51}00/",
        "branch_b": r"/\\(u|uu)u{1,51}00/",
        "overlap": r"/\\u{2,52}(0|00)/",
        "watchdog_group": r"/(payloads)/ nocase",
        "watchdog_split": r"/(payloads|payloads)/ nocase",
    }
    fixtures = OUT / "fixtures"
    fixtures.mkdir(exist_ok=True)
    for name, pattern in patterns.items():
        (fixtures / (name + ".yar")).write_text(
            "rule R { strings: $a = " + pattern + " condition: $a }\n"
        )
    (OUT / "fixture-patterns.json").write_text(json.dumps(patterns, indent=2) + "\n")
    print(len(rows), "samples", sum(r["bytes"] for r in rows), "bytes")


if __name__ == "__main__":
    main()
