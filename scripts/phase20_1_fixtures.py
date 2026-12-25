"""Check exact-4.5.2 compiler-generated verifier shapes against frozen arenas."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, "src")
sys.path.insert(0, "scripts")
from phase20_1_extract import program

from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.patterns.atoms import atoms_for_string
from yaradec.patterns.decoder import pattern_program_candidates

OUT = Path("build/phase20_1")


def shape(p):
    return [
        [n["raw_hex"] for n in p[d]["nodes"]] if p[d] else None for d in ("forward", "backward")
    ]


def main():
    ledger = json.loads((OUT / "five-rule-ledger.json").read_text())
    results = {}
    for path in sorted((OUT / "fixtures-out").glob("*.yarc")):
        arena = parse_compiled_file(path.read_bytes())
        rs = decode_ruleset(arena)
        s = rs.strings[0]
        refs = pattern_program_candidates(arena).get(0, [])
        programs = [
            dict(
                forward=program(arena, r.forward_offset), backward=program(arena, r.backward_offset)
            )
            for r in refs
        ]
        results[path.stem] = {
            "flags": s.flags,
            "payload": s.payload.hex(),
            "source": s.source_pattern,
            "programs": programs,
            "atoms": [(a.data.hex(), a.backtrack) for a in atoms_for_string(arena, 0)],
        }
    checks = []
    for family, index in [("jsp", 0), ("hp", 1), ("watchdog", 2)]:
        for side in ("original", "candidate"):
            fixture = results[f"{family}_{side}"]
            target = ledger[index][side]
            check = {
                "family": family,
                "side": side,
                "programs_equal": [shape(p) for p in fixture["programs"]]
                == [shape(p) for p in target["programs"]],
                "payload_equal": fixture["payload"] == target["payload"],
                "atoms_equal": sorted(fixture["atoms"])
                == sorted((a["data"], a["backtrack"]) for a in target["atoms"]),
                "fixture_flags": fixture["flags"],
                "target_flags": target["flags"],
            }
            checks.append(check)
    (OUT / "compiler-fixtures.json").write_text(
        json.dumps({"checks": checks, "fixtures": results}, indent=2) + "\n"
    )
    print(json.dumps(checks, indent=2))


if __name__ == "__main__":
    main()
