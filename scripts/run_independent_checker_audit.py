#!/usr/bin/env python3
"""Exercise the independent arena checker against exact artifacts and mutations."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts" / "independent_arena_check.py"
CORPUS = ROOT / "build" / "external" / "evaluation"
OUTPUT = ROOT / "build" / "independent-checker" / "phase8-audit.json"


def _accepted(data: bytes, directory: Path, name: str) -> bool:
    path = directory / name
    path.write_bytes(data)
    return (
        subprocess.run(
            [sys.executable, str(CHECKER), str(path), "--json"],
            check=False,
            capture_output=True,
            text=True,
        ).returncode
        == 0
    )


def main() -> int:
    records = [
        json.loads(line)
        for line in (CORPUS / "external-records.jsonl").read_text().splitlines()
        if line
    ]
    paths = [
        CORPUS
        / str(record["repository"])
        / "compiled"
        / f"{record['id']}.yarc"
        for record in records
        if record.get("status") == "compiled"
    ]
    valid = []
    with tempfile.TemporaryDirectory(prefix="independent-arena-", dir=ROOT / "build") as raw:
        directory = Path(raw)
        for path in paths:
            valid.append(_accepted(path.read_bytes(), directory, f"valid-{len(valid)}.yarc"))
        source = bytearray(paths[0].read_bytes())
        mutations: dict[str, bytes] = {}
        changed = source.copy()
        changed[0] ^= 0x01
        mutations["bad_magic"] = bytes(changed)
        changed = source.copy()
        first_offset = struct.unpack_from("<Q", changed, 6)[0]
        struct.pack_into("<Q", changed, 6, first_offset + 1)
        mutations["noncontiguous_section"] = bytes(changed)
        changed = source.copy()
        summary_offset = struct.unpack_from("<Q", changed, 6 + 11 * 12)[0]
        rules = struct.unpack_from("<I", changed, summary_offset)[0]
        struct.pack_into("<I", changed, summary_offset, rules + 1)
        mutations["summary_rule_count"] = bytes(changed)
        changed = source.copy()
        code_offset = struct.unpack_from("<Q", changed, 6 + 6 * 12)[0]
        changed[code_offset] = 0
        mutations["unknown_opcode"] = bytes(changed)
        changed = source.copy()
        code_size = struct.unpack_from("<I", changed, 6 + 6 * 12 + 8)[0]
        changed[code_offset + code_size - 1] = 13
        mutations["truncated_final_push"] = bytes(changed)
        mutation_results = {
            name: not _accepted(data, directory, f"mutation-{name}.yarc")
            for name, data in mutations.items()
        }
    report = {
        "schema": "yaradec.independent-checker-audit/v1",
        "checker_imports_yaradec": False,
        "compiled_artifacts_checked": len(valid),
        "compiled_artifacts_accepted": sum(valid),
        "mutations": mutation_results,
        "mutations_rejected": sum(mutation_results.values()),
        "incorrect_acceptances": sum(not value for value in mutation_results.values()),
        "independence_scope": (
            "focused structural checks only; it does not independently reconstruct IR, "
            "normalize pattern graphs, or prove semantic equivalence"
        ),
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if all(valid) and all(mutation_results.values()) else 2


if __name__ == "__main__":
    raise SystemExit(main())
