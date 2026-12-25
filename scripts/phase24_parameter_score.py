"""Raw strict versus explicitly diagnostic fence removal, using frozen labels."""

import json
import statistics
from pathlib import Path

from yaradec_crypto.core import CryptoError, strict_json

OUT = Path("build/phase24/model")


def unFence(text):
    lines = text.strip().splitlines()
    if len(lines) >= 3 and lines[0] in ("```json", "```") and lines[-1] == "```":
        return "\n".join(lines[1:-1])
    return text


def main():
    results = {}
    for experiment in ("workflow", "parameters"):
        folder = OUT if experiment == "workflow" else OUT / "parameters"
        rows = {
            r["id"]: r for r in map(json.loads, (folder / "heldout.jsonl").read_text().splitlines())
        }
        results[experiment] = {}
        for model in ("adapter-1.5b", "larger-7b"):
            outputs = list(
                map(
                    json.loads,
                    (folder / "outputs" / (model + "-heldout.jsonl")).read_text().splitlines(),
                )
            )
            counts = {
                mode: {
                    "parseable": 0,
                    "closed_schema": 0,
                    "exact": 0,
                    "incorrect_nonabstaining": 0,
                    "fields": {k: 0 for k in next(iter(rows.values()))["expected"]},
                }
                for mode in ("raw", "fence_removed_diagnostic")
            }
            for result in outputs:
                target = rows[result["id"]]["expected"]
                for mode in counts:
                    text = result["output"] if mode == "raw" else unFence(result["output"])
                    try:
                        value = strict_json(text.encode())
                    except CryptoError:
                        continue
                    counts[mode]["parseable"] += 1
                    if set(value) != set(target):
                        continue
                    counts[mode]["closed_schema"] += 1
                    counts[mode]["exact"] += value == target
                    unknown = value.get("algorithm") == "UNKNOWN" and (
                        value.get("action", "ABSTAIN") == "ABSTAIN"
                    )
                    counts[mode]["incorrect_nonabstaining"] += value != target and not unknown
                    for key in target:
                        counts[mode]["fields"][key] += (
                            type(value[key]) is type(target[key]) and value[key] == target[key]
                        )
            results[experiment][model] = {
                "records": len(rows),
                "metrics": counts,
                "median_seconds": statistics.median(r["seconds"] for r in outputs),
                "truncated": sum(r["finish_reason"] == "length" for r in outputs),
            }
    (OUT / "diagnostic-evaluation.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
