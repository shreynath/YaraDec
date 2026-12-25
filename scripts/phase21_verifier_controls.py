"""Reproduce the frozen comparator's external-default omission on benign source."""

from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path

import yara

from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.verification.ruleset_diff import EXACT, compare_rules


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    source = "rule External_Default_Control { condition: ext == 1 }"
    pairs = []
    matches = []
    for name, value in (("left", 1), ("right", 0)):
        compiled = yara.compile(source=source, externals={"ext": value})
        path = args.output / f"{name}.yarc"
        compiled.save(str(path))
        matches.append([match.rule for match in compiled.match(data=b"")])
        arena = parse_compiled_file(path.read_bytes())
        pairs.append((arena, decode_ruleset(arena, retain_pattern_evidence=False)))
    rows = compare_rules(*pairs[0], *pairs[1])
    assert len(rows) == 1 and rows[0].status == EXACT
    assert matches[0] != matches[1]
    result = {
        "schema": "yaradec.phase21-verifier-counterexample/v1",
        "source": source,
        "compiler": f"host yara-python {yara.__version__}",
        "mutation": "integer external default 1 to 0; name and type unchanged",
        "comparison": [dataclasses.asdict(row) for row in rows],
        "native_matches": matches,
        "semantic_difference": True,
        "controlled_benign": True,
        "finding": "per-rule exactness omits external defaults; not whole-artifact acceptance",
        "adaptation": "none; frozen comparator unchanged",
    }
    (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
