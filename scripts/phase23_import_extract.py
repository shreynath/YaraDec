"""Extract actual frozen import operands/order and their neighboring rule identities."""

import hashlib
import json
from pathlib import Path

from scripts.phase20_audit import CANDIDATE, ORIGINAL, _load

from yaradec.binary.parser import read_c_string
from yaradec.disassembler.decoder import disassemble

OUT = Path("build/phase23/imports")


def main():
    summaries = {}
    for side, path in (("original", ORIGINAL), ("candidate", CANDIDATE)):
        arena, rules = _load(path)
        instructions = disassemble(arena, max_instructions=4_000_000)

        def name(ref):
            return read_c_string(arena, ref, limit=1024 * 1024)

        def identity(index):
            if index is None:
                return None
            rule = rules.rules[index]
            return {"index": index, "namespace": rule.namespace, "identifier": rule.identifier}

        following = {}
        next_rule = None
        for instruction in reversed(instructions):
            if instruction.name == "OP_INIT_RULE":
                next_rule = instruction.rule_index
            if instruction.name == "OP_IMPORT":
                following[instruction.offset] = next_rule
        rows = []
        previous = active = None
        console_rules = set()
        for index, instruction in enumerate(instructions):
            if instruction.name == "OP_INIT_RULE":
                active = instruction.rule_index
            if instruction.name == "OP_MATCH_RULE":
                previous = instruction.rule_index
            if instruction.name == "OP_OBJ_LOAD" and name(instruction.reference) == "console":
                console_rules.add(active)
            if instruction.name != "OP_IMPORT":
                continue
            rows.append(
                {
                    "ordinal": len(rows),
                    "instruction_index": index,
                    "code_offset": instruction.offset,
                    "operand_bytes_hex": arena.section(6)
                    .data[instruction.offset + 1 : instruction.offset + 9]
                    .hex(),
                    "reference": {
                        "section": instruction.reference.buffer_id,
                        "offset": instruction.reference.offset,
                    },
                    "module": name(instruction.reference),
                    "preceding_completed_rule": identity(previous),
                    "following_rule": identity(following[instruction.offset]),
                }
            )
        (OUT / (side + "-import-sequence.json")).write_text(json.dumps(rows, indent=2) + "\n")
        unique = []
        for row in rows:
            if row["module"] not in [r["module"] for r in unique]:
                unique.append(row)
        summaries[side] = {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "imports": len(rows),
            "first_imports": unique,
            "module_names": sorted({r["module"] for r in rows}),
            "total_instructions": len(instructions),
            "console_rules": [identity(i) for i in sorted(console_rules)],
        }
        print(side, len(rows), [(r["module"], r["following_rule"]) for r in unique], flush=True)
    (OUT / "sequence-summary.json").write_text(json.dumps(summaries, indent=2) + "\n")


if __name__ == "__main__":
    main()
