"""Preserve the five actual discrepancies without loading arenas into libyara."""

from __future__ import annotations

import dataclasses
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, "src")
sys.path.insert(0, "scripts")
import phase20_audit as audit

from yaradec.binary.format import RE_CODE
from yaradec.disassembler.decoder import disassemble
from yaradec.patterns.atoms import atoms_for_strings
from yaradec.patterns.decoder import _OPS, pattern_program_candidates
from yaradec.verification import ruleset_diff as diff

OUT = Path("build/phase20_1")


def program(arena, start):
    if start is None:
        return None
    data = arena.section(RE_CODE).data
    pending = [start]
    seen = {}
    while pending:
        offset = pending.pop()
        if offset in seen:
            continue
        name, width = _OPS[data[offset]]
        raw = data[offset : offset + 1 + width]
        operand = raw[1:]
        nxt = offset + len(raw)
        edges = [] if name == "MATCH" else [nxt]
        if name == "JUMP":
            edges = [offset + struct.unpack("<h", operand)[0]]
        elif name.startswith("SPLIT"):
            edges += [offset + struct.unpack("<h", operand[1:])[0]]
        elif name.startswith(("REPEAT_START", "REPEAT_END")):
            edges += [offset + struct.unpack("<i", operand[4:])[0]]
        seen[offset] = dict(
            offset=offset,
            relative=offset - start,
            name=name,
            raw_hex=raw.hex(),
            operand_hex=operand.hex(),
            edges=edges,
        )
        pending.extend(edges)
    return dict(entry=start, nodes=[seen[x] for x in sorted(seen)])


def main():
    baseline = json.loads((OUT / "baseline.json").read_text())
    wanted = {
        (r["namespace"], r["rule"])
        for r in baseline["exceptions"]
        if r["status"] == "matching_relevant_discrepancy"
    }
    result = {key: dict(namespace=key[0], rule=key[1]) for key in sorted(wanted)}
    for side, path in [("original", audit.ORIGINAL), ("candidate", audit.CANDIDATE)]:
        print("loading", side, flush=True)
        arena, ruleset = audit._load(path)
        refs = pattern_program_candidates(arena)
        bodies = diff._bodies(disassemble(arena, max_instructions=4_000_000))
        selected = [r for r in ruleset.rules if (r.namespace, r.identifier) in wanted]
        indices = {
            s.index
            for r in selected
            for s in r.strings
            if s.identifier in ("$jstring21", "$s3", "$payload")
        }
        atoms = atoms_for_strings(arena, indices)
        for rule in selected:
            ident = (
                "$jstring21"
                if "JSP" in rule.identifier
                else "$payload"
                if "Watchdog" in rule.identifier
                else "$s3"
            )
            string = next(s for s in rule.strings if s.identifier == ident)
            detail = dataclasses.asdict(string)
            detail["payload"] = string.payload.hex()
            detail["atoms"] = [
                {**dataclasses.asdict(a), "data": a.data.hex()} for a in atoms.get(string.index, [])
            ]
            detail["programs"] = [
                dict(
                    pool_index=r.pool_index,
                    forward=program(arena, r.forward_offset),
                    backward=program(arena, r.backward_offset),
                )
                for r in refs.get(string.index, [])
            ]
            detail["condition"] = [
                dict(offset=i.offset, name=i.name, operand=repr(i)) for i in bodies[rule.index]
            ]
            result[(rule.namespace, rule.identifier)][side] = detail
        print("extracted", side, flush=True)
    (OUT / "five-rule-ledger.json").write_text(json.dumps(list(result.values()), indent=2) + "\n")
    for row in result.values():
        print(row["namespace"], row["rule"])
        for side in ("original", "candidate"):
            s = row[side]
            print(side, s["flags"], s["source_pattern"], s["payload"], s["atoms"][:4])
            for p in s["programs"]:
                for direction in ("forward", "backward"):
                    print(
                        direction,
                        [
                            (n["relative"], n["name"], n["operand_hex"])
                            for n in p[direction]["nodes"]
                        ]
                        if p[direction]
                        else None,
                    )


if __name__ == "__main__":
    main()
