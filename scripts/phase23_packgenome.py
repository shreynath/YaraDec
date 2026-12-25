"""Post-adaptation static v19 evaluation; never replaces frozen first-pass failures."""

import hashlib
import json
import time
from pathlib import Path

from yaradec.legacy.v19 import decode, disassemble, parse, recover

OUT = Path("build/phase23/legacy/packgenome")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    files = [*Path("src/yaradec/legacy").glob("*.py"), Path("src/yaradec/disassembler/decoder.py")]
    (OUT / "implementation-freeze.json").write_text(
        json.dumps({str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}, indent=2)
        + "\n"
    )
    inventory = json.loads(Path("build/phase22/legacy/packgenome-static.json").read_text())
    results = []
    for entry in inventory:
        item = entry["acquisition"]
        sha = item["sha256"]
        path = Path(item.get("stored_object", "build/phase21/acquisition/objects/" + sha))
        assert hashlib.sha256(path.read_bytes()).hexdigest() == sha
        dest = OUT / sha
        dest.mkdir(exist_ok=True)
        row = {
            "sha256": sha,
            "publisher": "PackGenome",
            "evaluation": "POST_ADAPTATION",
            "first_pass": "UNSUPPORTED_VERSION_19 (preserved Phase21 evidence)",
            "producer_compiler": "UNESTABLISHED",
            "candidate_compiler": "4.2.0 / 136794355c51242b595af42309a234846d534e8b",
            "runtime": "NOT_RUN",
            "semantic_acceptance": "NOT_ESTABLISHED",
        }
        started = time.monotonic()
        try:
            arena = parse(path.read_bytes())
            row["parse"] = "PASS"
            rules = decode(arena)
            row.update(
                rules=rules.summary.num_rules,
                strings=rules.summary.num_strings,
                namespaces=rules.summary.num_namespaces,
                externals=[vars(e) for e in rules.externals],
                supported_patterns=sum(s.supported for s in rules.strings),
            )
            instructions = disassemble(arena)
            row["instructions"] = len(instructions)
            recovery = recover(path.read_bytes())
            row["conditions_recovered"] = sum(r.supported for r in recovery.conditions.rules)
            row["rendered_rules"] = sum(r.supported for r in recovery.outcomes)
            row["complete_source_bundle"] = recovery.complete
            records = [
                {
                    "namespace": r.rule.namespace,
                    "rule": r.rule.identifier,
                    "supported": r.supported,
                    "reason": r.reason,
                }
                for r in recovery.outcomes
            ]
            (dest / "rules.json").write_text(json.dumps(records, indent=2) + "\n")
            bundle = []
            for index, (namespace, source) in enumerate(recovery.source_bundle().items()):
                name = f"namespace-{index:04d}.yar"
                (dest / name).write_text(source)
                bundle.append({"namespace": namespace, "source": name})
            (dest / "bundle.json").write_text(json.dumps(bundle, indent=2) + "\n")
            row["source_bundle"] = str(dest / "bundle.json")
        except Exception as exc:
            row.update(error=f"{type(exc).__name__}: {exc}", status="REJECTED_AT_RECORDED_STAGE")
        row["seconds"] = time.monotonic() - started
        results.append(row)
        (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(row, flush=True)


if __name__ == "__main__":
    main()
