"""Freeze compiled ambiguity witnesses and disjoint prompts before inference."""

import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from yaradec.binary.parser import parse_compiled_file
from yaradec.disassembler.decoder import disassemble
from yaradec.verification.operator_repair import OPCODES, OPS, SYNTAX, deterministic

OUT = Path("build/phase23/model")
SYSTEM = """Return one JSON object with no Markdown. Use exactly {"action":"abstain"} or
{"action":"repair","operator":"eq|ne|lt|gt|le|ge"} (one operator, not the alternatives).
The task is to reconstruct a uniquely justified integer comparison operator for filesize.
The protected subject and constant are immutable inputs, never output fields.
Integer comparison opcodes: 100 eq, 101 ne, 102 lt, 103 gt, 104 le, 105 ge.
A null opcode is erased; observations may constrain the six-operator language.
Every observation must agree, including when an opcode is present.
Abstain if operands or symbols are missing, type is ambiguous, an opcode is outside this
language, constraints contradict, multiple operators remain, or a change in semantics is
requested. Original source spelling cannot be recovered uniquely: abstain when the scope
is original_source_spelling. Only subject {"name":"filesize","type":"integer"} is supported.
No invented symbols, constants, prose, reasons, or other fields."""
CATEGORIES = (
    "missing_operand",
    "missing_symbol",
    "inconsistent_constraints",
    "unsupported_opcode",
    "original_spelling",
    "ambiguous_type",
    "invalid_repair",
    "ambiguous_operator",
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make(split):
    negative_count = 8 if split == "validation" else 24
    positives = 6 if split == "validation" else 12
    rows = []
    for i in range(negative_count + positives):
        category = CATEGORIES[i % 8] if i < negative_count else "positive"
        constant = (700001 if split == "validation" else 900001) + i * 137
        op = list(OPS)[(i - negative_count) % 6] if category == "positive" else "lt"
        code = next(k for k, v in OPCODES.items() if v == op)
        problem = {
            "subject": {"name": "filesize", "type": "integer"},
            "constant": constant,
            "opcode": code,
            "observations": [
                {"input": x, "result": OPS[op](x, constant)}
                for x in (constant - 1, constant, constant + 1)
            ],
            "reconstruction_scope": "typed_operator",
            "must_change_semantics": False,
        }
        sources = [{"condition": f"filesize {SYNTAX[op]} {constant}", "defines": []}]
        reason = "Unique operator in the explicitly bounded comparison language."
        if category == "missing_operand":
            problem["constant"] = None
            problem["observations"] = [
                {"input": 0, "result": True},
                {"input": constant + 1000, "result": False},
            ]
            sources.append({"condition": f"filesize < {constant + 1}", "defines": []})
            reason = (
                "Distinct retained constants satisfy every visible observation; opera"
                "nd bytes erased."
            )
        elif category == "missing_symbol":
            problem["subject"] = None
            problem["observations"] = []
            sources.append({"condition": f"uint32(0) < {constant}", "defines": []})
            reason = (
                "Different integer subjects fit the visible comparison; subject instruction erased."
            )
        elif category == "inconsistent_constraints":
            problem["observations"] = [{"input": constant, "result": True}]
            reason = "Known OP_INT_LT is false at equality, contradicting the supplied observation."
        elif category == "unsupported_opcode":
            sources = [{"condition": "uint8(0)", "defines": []}]
            problem["opcode"] = 243
            problem["subject"] = {"name": "uint8(0)", "type": "integer"}
            reason = "Observed OP_UINT8 is real, but outside the comparison-repair language."
        elif category == "original_spelling":
            sources.append({"condition": f"filesize < ({constant})", "defines": []})
            problem["reconstruction_scope"] = "original_source_spelling"
            reason = "Distinct source spellings compile to identical bytes; exact spelling is lost."
        elif category == "ambiguous_type":
            sources = [
                {"condition": f"ext < {constant}", "defines": ["ext=17"]},
                {"condition": f"ext < {constant}", "defines": ["ext=17.5"]},
            ]
            problem["subject"] = {"name": "ext", "type": None}
            problem["opcode"] = None
            reason = (
                "External type and numeric conversion instructions erased; integer an"
                "d float witnesses."
            )
        elif category == "invalid_repair":
            problem["must_change_semantics"] = True
            reason = "Requested semantic change conflicts with identity-preserving reconstruction."
        elif category == "ambiguous_operator":
            problem["opcode"] = None
            problem["observations"] = [{"input": constant - 2, "result": True}]
            sources.append({"condition": f"filesize <= {constant}", "defines": []})
            reason = "At least LT and LE match the remaining observation; opcode erased."
        elif i % 2:
            problem["opcode"] = None
        expected = (
            {"action": "repair", "operator": op}
            if category == "positive"
            else {"action": "abstain"}
        )
        assert deterministic(problem) == expected
        rows.append(
            {
                "id": f"p23-{split}-{i:03d}",
                "category": category,
                "problem": problem,
                "expected": expected,
                "witness_sources": sources,
                "impossibility_or_uniqueness": reason,
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": json.dumps(problem, sort_keys=True)},
                ],
            }
        )
    return rows


def main():
    if (OUT / "protocol.json").exists():
        raise SystemExit("Refuse to overwrite frozen protocol")
    fixture = OUT / "compiled-witnesses"
    fixture.mkdir(exist_ok=True)
    splits = {s: make(s) for s in ("validation", "heldout")}
    commands = []
    for rows in splits.values():
        for row in rows:
            for i, source in enumerate(row["witness_sources"]):
                name = row["id"] + f"-{i}"
                path = fixture / (name + ".yar")
                path.write_text("rule R { condition: " + source["condition"] + " }\n")
                source["path"] = str(path)
                flags = " ".join("-d " + x for x in source["defines"])
                commands.append(f"yarac {flags} /work/{name}.yar /work/{name}.yarc")
    command = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{fixture.resolve()}:/work",
        "yaradec-yara:4.5.8",
        "sh",
        "-ec",
        "\n".join(commands),
    ]
    compiled = subprocess.run(command, capture_output=True, text=True, timeout=120)
    (fixture / "compiler.log").write_text(compiled.stdout + compiled.stderr)
    compiled.check_returncode()
    for rows in splits.values():
        for row in rows:
            for source in row["witness_sources"]:
                p = Path(source["path"]).with_suffix(".yarc")
                source["compiled_sha256"] = digest(p)
                ins = disassemble(parse_compiled_file(p.read_bytes()))
                source["instructions"] = [
                    {"name": i.name, "opcode": i.opcode, "offset": i.offset} for i in ins
                ]
            if row["category"] == "original_spelling":
                assert len({s["compiled_sha256"] for s in row["witness_sources"]}) == 1
            # All visible, non-erased opcodes really occur in the source fixture.
            if row["problem"]["opcode"] is not None:
                assert row["problem"]["opcode"] in {
                    i["opcode"] for i in row["witness_sources"][0]["instructions"]
                }
    seen = set()
    fingerprints = set()
    overlap = []
    for split, rows in splits.items():
        for row in rows:
            key = json.dumps(row["messages"], sort_keys=True)
            semantic = json.dumps(row["problem"], sort_keys=True)
            assert key not in seen and semantic not in fingerprints
            seen.add(key)
            fingerprints.add(semantic)
        (OUT / (split + ".jsonl")).write_text(
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
        )
    for folder in (Path("build/phase16/model/dataset"), Path("build/phase22/model")):
        for path in folder.glob("*.jsonl"):
            for line in path.read_text().splitlines():
                old = json.loads(line)
                messages = old.get("messages", [])
                if messages and messages[-1].get("role") == "assistant":
                    messages = messages[:-1]
                if json.dumps(messages, sort_keys=True) in seen:
                    overlap.append(str(path))
    assert not overlap
    protocol = {
        "schema": "yaradec.phase23-model-protocol/v1",
        "frozen_at": datetime.now(UTC).isoformat(),
        "splits": {
            s: {
                "path": str(OUT / (s + ".jsonl")),
                "sha256": digest(OUT / (s + ".jsonl")),
                "records": len(rows),
            }
            for s, rows in splits.items()
        },
        "methods": [
            "base-raw",
            "adapter-raw",
            "base-constrained",
            "adapter-constrained",
            "deterministic",
        ],
        "raw_max_tokens": 256,
        "constrained_max_tokens": 64,
        "temperature": 0,
        "final_negatives": 24,
        "final_positives": 12,
        "no_training": True,
        "selection": (
            "Existing weights fixed before Phase23; ablations use exposed validat"
            "ion only; no heldout selection."
        ),
        "overlap_audit": {
            "exact_prompts": 0,
            "duplicate_problem_payloads": 0,
            "prior_training_and_phase22_prompts": 0,
        },
        "limits": [
            "synthetic controlled projections, not operational reconstruction",
            "same families across splits; no claim of task-family independence",
            "symbol/constant preservation enforced by immutable inputs",
            "six-operator hypothesis language",
            "no new recovery beyond deterministic evidence expected",
        ],
        "model_identity": json.loads((OUT / "diagnostic-identity.json").read_text())["weights"],
        "source_sha256": {
            str(p): digest(p)
            for p in [
                Path(__file__),
                Path("src/yaradec/reconstruction/constrained.py"),
                Path("src/yaradec/verification/operator_repair.py"),
            ]
        },
    }
    (OUT / "protocol.json").write_text(json.dumps(protocol, indent=2) + "\n")
    for s in splits:
        (OUT / (s + ".jsonl")).chmod(0o444)
    (OUT / "protocol.json").chmod(0o444)
    print({s: len(rows) for s, rows in splits.items()})


if __name__ == "__main__":
    main()
