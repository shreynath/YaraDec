"""Bind independent restricted proofs to a fresh complete structural ledger."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

OUT = Path("build/phase20_1")


def main():
    previous = [
        json.loads(x) for x in Path("build/phase20/rule-status.jsonl").read_text().splitlines()
    ]
    current = [
        json.loads(x) for x in (OUT / "structural/rule-status.jsonl").read_text().splitlines()
    ]
    assert previous == current
    proofs = json.loads((OUT / "restricted-proofs.json").read_text())
    bykey = {(p["namespace"], p["rule"]): p for p in proofs}
    assert len(bykey) == 5
    sha = hashlib.sha256((OUT / "restricted-proofs.json").read_bytes()).hexdigest()
    transitions = []
    for row in current:
        key = (row["namespace"], row["rule"])
        row["prior_status"] = row["status"]
        if key in bykey:
            assert row["status"] == "matching_relevant_discrepancy"
            proof = bykey[key]
            assert (
                proof["input_sha256"]["original"]
                == "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
            )
            assert (
                proof["input_sha256"]["candidate"]
                == "0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e"
            )
            row["disposition"] = proof["status"]
            row["status"] = (
                "compiler_optimization_difference"
                if proof["status"] == "COMPILER_OPTIMIZATION_DIFFERENCE"
                else "restricted_semantic_proof"
            )
            row["evidence"] = {
                "file": "restricted-proofs.json",
                "sha256": sha,
                "string": proof["string"],
                "scope": proof["model"],
            }
            transitions.append(row)
        elif row["status"] == "normalized_nonobservable":
            row["evidence"] = {
                "file": "build/phase19_3/greedy-inventory.json",
                "candidate_binding": "build/phase19_3/summary.json",
                "scope": "unchanged historical restricted greedy-flag proof",
            }
        elif row["status"] == "restricted_semantic_proof":
            row["evidence"] = {
                "file": "docs/PHASE20_RULESET_VALIDATION.md",
                "scope": ("unchanged historical restricted proof; "
                          "fresh structural comparison reproduces its prerequisites"),
            }
    assert len(current) == len({(r["namespace"], r["rule"]) for r in current}) == 16093
    (OUT / "rule-status.jsonl").write_text("".join(json.dumps(r) + "\n" for r in current))
    (OUT / "status-transitions.json").write_text(json.dumps(transitions, indent=2) + "\n")
    summary = {
        "rules": len(current),
        "before": dict(Counter(r["status"] for r in previous)),
        "after": dict(Counter(r["status"] for r in current)),
        "raw_structural_discrepancies_remaining": 5,
        "unresolved_classifications": 0,
        "source_defects_confirmed": 0,
        "candidate_rebuilt": False,
        "whole_artifact_semantic_acceptance": "INCONCLUSIVE",
        "byte_identical": False,
        "unsupported_properties": [
            "universal module/external/environment behavior",
            "resource failure equivalence",
            "all-rule positive runtime coverage",
        ],
    }
    (OUT / "classification-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
