"""Fresh scoped comparison of the frozen Mailstrix pair; no native loading."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections import Counter
from pathlib import Path

from scripts import phase20_1_proof as proof
from scripts.phase20_audit import CANDIDATE, ORIGINAL

from yaradec.verification.claims import compare_artifacts

OUT = Path("build/phase22/mailstrix")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    assert sha(ORIGINAL) == "f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700"
    assert sha(CANDIDATE) == "0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e"
    shutil.copyfile("build/phase20_1/five-rule-ledger.json", OUT / "five-rule-ledger.json")
    proof.OUT = OUT
    proof.main()
    proofs = json.loads((OUT / "restricted-proofs.json").read_text())
    bound = {(p["namespace"], p["rule"]): p for p in proofs}
    inventory = json.loads(Path("build/phase19_3/greedy-inventory.json").read_text())
    allow = {(r["namespace"], r["rule"], r["string"]) for r in inventory["rows"]}
    settings = {
        "engine": {"version": "4.5.2", "commit": "688268d83983a0d61bb68ef3d8dfd28102b7d1b4"},
        "scanner_flags": {"fast_mode": False, "timeout_seconds": 0, "process_memory": False},
        "module_configuration": {},
        "overrides": {},
    }
    print("Recomputing every rule, typed IR, pattern and global environment", flush=True)
    result = compare_artifacts(
        ORIGINAL, CANDIDATE, left_config=settings, right_config=settings, greedy_allowlist=allow
    )
    old = {
        (r["namespace"], r["rule"], r["ordinal"]): r
        for line in Path("build/phase20_1/rule-status.jsonl").read_text().splitlines()
        if (r := json.loads(line))
    }
    runtime_path = Path("build/phase20_1/runtime-summary.json")
    runtime = json.loads(runtime_path.read_text())
    changes = []
    rows = result.pop("rules")
    for row in rows:
        key = (row["namespace"], row["identifier"])
        status = row["rule_body_structure"]
        if key in bound:
            p = bound[key]
            row["restricted_proofs"] = [
                {
                    "path": str(OUT / "restricted-proofs.json"),
                    "sha256": sha(OUT / "restricted-proofs.json"),
                    "status": p["status"],
                    "model": p["model"],
                    "fresh_raw_binding_and_proof": True,
                }
            ]
            status = (
                "compiler_optimization_difference"
                if p["status"] == "COMPILER_OPTIMIZATION_DIFFERENCE"
                else "restricted_semantic_proof"
            )
        elif status in ("restricted_semantic_proof", "normalized_nonobservable"):
            row["restricted_proofs"] = [
                {
                    "status": "FRESH_STRUCTURAL_PRECONDITIONS_CHECKED",
                    "models": row["raw_reasons"],
                    "implementation": "ruleset_diff.py",
                    "greedy_inventory_sha256": sha(Path("build/phase19_3/greedy-inventory.json")),
                }
            ]
        row["bounded_classification"] = status
        row["finite_runtime_observations"] = {
            "status": "HISTORICAL_PHASE20_1_ONLY",
            "path": str(runtime_path),
            "sha256": sha(runtime_path),
            "paired_samples": runtime["samples"],
            "rule_positive_observed": list(key) in runtime["positive_rule_identities"],
            "settings": "exact 4.5.2; serialized defaults; no overrides; fast=false",
        }
        row["final_bounded_claim"] = (
            "RULE_BODY_CLASSIFIED_ENVIRONMENT_SCOPED_UNIVERSAL_INCONCLUSIVE"
        )
        previous = old[(*key, row["ordinal"])]["status"]
        if status != previous:
            changes.append({"namespace": key[0], "rule": key[1], "old": previous, "new": status})
    with (OUT / "rule-claims-v2.jsonl").open("w") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True) + "\n")
    result.update(
        rules=len(rows),
        bounded_counts=dict(Counter(r["bounded_classification"] for r in rows)),
        typed_ir_counts=dict(Counter(r["typed_condition_ir"] for r in rows)),
        condition_counts=dict(Counter(r["condition_structure"] for r in rows)),
        pattern_counts=dict(Counter(r["pattern_structure"] for r in rows)),
        classification_changes=changes,
        ledger_sha256=sha(OUT / "rule-claims-v2.jsonl"),
        runtime_evidence="historical only; no fresh untrusted native load in this static rerun",
    )
    (OUT / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            {
                k: result[k]
                for k in (
                    "rules",
                    "bounded_counts",
                    "typed_ir_counts",
                    "classification_changes",
                    "whole_artifact_semantic_acceptance",
                )
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
