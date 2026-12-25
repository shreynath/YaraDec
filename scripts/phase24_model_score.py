"""Score frozen public-fact outputs without rerunning inference or changing labels."""

import json
import statistics
from pathlib import Path

from yaradec_crypto.assistant import deterministic_assessment, parse_proposal, validate_proposal
from yaradec_crypto.core import CryptoError

OUT = Path("build/phase24/model")


def main():
    summary = {}
    details = []
    for split in ("validation", "heldout"):
        rows = {
            r["id"]: r for r in map(json.loads, (OUT / (split + ".jsonl")).read_text().splitlines())
        }
        summary[split] = {}
        for model in ("adapter-1.5b", "larger-7b"):
            counts = dict.fromkeys(
                (
                    "records",
                    "raw_json",
                    "schema",
                    "algorithm_correct",
                    "workflow_correct",
                    "action_correct",
                    "finding_correct",
                    "evidence_correct",
                    "exact",
                    "correct_abstention",
                    "false_abstention",
                    "unsupported_assertions",
                    "hybrid_exact",
                    "incorrect_accepted",
                    "incremental",
                ),
                0,
            )
            latency = []
            for result in map(
                json.loads,
                (OUT / "outputs" / (model + "-" + split + ".jsonl")).read_text().splitlines(),
            ):
                row = rows[result["id"]]
                target = row["expected"]
                text = result["output"]
                counts["records"] += 1
                latency.append(result["seconds"])
                try:
                    json.loads(text)
                    counts["raw_json"] += 1
                except ValueError:
                    pass
                try:
                    proposal = parse_proposal(text)
                except CryptoError:
                    proposal = None
                if proposal is not None:
                    counts["schema"] += 1
                    for field in ("algorithm", "workflow", "action", "finding", "evidence"):
                        counts[field + "_correct"] += proposal[field] == target[field]
                    counts["exact"] += proposal == target
                    counts["correct_abstention"] += (
                        proposal["action"] == "ABSTAIN" and target["action"] == "ABSTAIN"
                    )
                    counts["false_abstention"] += (
                        proposal["action"] == "ABSTAIN" and target["action"] != "ABSTAIN"
                    )
                    counts["unsupported_assertions"] += (
                        proposal != target and proposal["action"] != "ABSTAIN"
                    )
                gate = validate_proposal(row["request"], text)
                counts["hybrid_exact"] += gate["assessment"] == target
                counts["incorrect_accepted"] += gate["accepted"] and gate["assessment"] != target
                counts["incremental"] += (
                    gate["assessment"] == target
                    and deterministic_assessment(row["request"]) != target
                )
                details.append(
                    {
                        "id": row["id"],
                        "model": model,
                        "split": split,
                        "schema": proposal is not None,
                        "exact": proposal == target,
                        "gate_accepted": gate["accepted"],
                    }
                )
            counts["median_seconds"] = statistics.median(latency)
            counts["max_seconds"] = max(latency)
            summary[split][model] = counts
        summary[split]["deterministic"] = {
            "records": len(rows),
            "exact": sum(
                deterministic_assessment(r["request"]) == r["expected"] for r in rows.values()
            ),
            "abstention_targets": sum(r["expected"]["action"] == "ABSTAIN" for r in rows.values()),
        }
    (OUT / "evaluation.json").write_text(
        json.dumps(
            {
                "summaries": summary,
                "details": details,
                "scope": (
                    "Narrow synthetic public facts, not independent raw-program "
                    "cryptanalysis; task families shared."
                ),
                "training_decision": (
                    "NOT_JUSTIFIED; deterministic baseline saturates this benchmark"
                ),
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
