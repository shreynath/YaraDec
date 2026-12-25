"""Recount saved model outputs without redefining historical acceptance."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase21/model"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def shape(task: str, value: object) -> bool:
    """Explicit post-hoc target-shape audit, not historical 'schema_valid'."""
    if not isinstance(value, dict):
        return False
    if task == "A":
        return (
            set(value) == {"condition", "task"}
            and isinstance(value["condition"], str)
            and value["task"] == "ir_to_condition"
        )
    if task == "B":
        if value.get("action") == "abstain":
            return set(value) == {"action", "reason"} and isinstance(value["reason"], str)
        return (
            set(value) == {"action", "value"}
            and value.get("action") == "replace"
            and isinstance(value["value"], str)
        )
    return (
        set(value) == {"ambiguity", "condition", "summary", "task", "threat_attribution"}
        and value.get("task") == "explain"
        and value.get("threat_attribution") is None
        and all(isinstance(value.get(k), str) for k in ("ambiguity", "condition", "summary"))
    )


def main() -> None:
    reports = {}
    paths = {
        "historical_base": "build/phase16/model/base-evaluation.json",
        "historical_selected": ("build/phase16/model/YaraDec-IR-1.5B-v0.1/heldout-evaluation.json"),
        "replay_base": "build/phase21/model/base-replay.json",
        "replay_adapter": "build/phase21/model/adapter-replay.json",
    }
    for name, relative in paths.items():
        path = ROOT / relative
        data = json.loads(path.read_text())
        tasks = {}
        for task in "ABC":
            records = [r for r in data["records"] if r["task"] == task]
            counts: Counter[str] = Counter()
            for record in records:
                try:
                    parsed = json.loads(record["output"])
                except json.JSONDecodeError:
                    parsed = None
                counts["examples"] += 1
                counts["json_object"] += isinstance(parsed, dict)
                counts["posthoc_target_shape_valid"] += shape(task, parsed)
                counts["historical_gate_accepted"] += record["accepted"]
                gate = record.get("compiler_gate")
                counts["compiler_checked"] += gate is not None
                counts["compiled"] += bool(gate and gate["compiled"])
                counts["condition_code_identical"] += bool(
                    gate and gate["condition_code_identical"]
                )
                counts["abstentions"] += bool(
                    isinstance(parsed, dict) and parsed.get("action") == "abstain"
                )
            tasks[task] = dict(counts)
        reports[name] = {
            "path": relative,
            "sha256": sha(path),
            "by_task": tasks,
            "metrics": data["metrics"],
            "load_seconds": data.get("load_seconds"),
            "mlx_peak_memory_bytes": data.get("mlx_peak_memory_bytes"),
            "rss_bytes": data.get("process_peak_rss_bytes"),
        }
    splits = {}
    dataset = ROOT / "build/phase16/model/dataset"
    for split in ("train", "valid", "test"):
        path = dataset / f"{split}.jsonl"
        records = [json.loads(line) for line in path.read_text().splitlines()]
        splits[split] = {
            "examples": len(records),
            "sha256": sha(path),
            "hashes": sorted({r["metadata"]["compiled_sha256"] for r in records}),
            "structures": sorted({r["metadata"]["structure"] for r in records}),
        }
    overlaps = {}
    for left, right in (("train", "valid"), ("train", "test"), ("valid", "test")):
        overlaps[f"{left}/{right}"] = {
            key: sorted(set(splits[left][key]) & set(splits[right][key]))
            for key in ("hashes", "structures")
        }
    result = {
        "schema": "yaradec.phase21-model-audit/v1",
        "reports": reports,
        "splits": splits,
        "split_overlap": overlaps,
        "actual_repair_categories": {
            split: dict(
                Counter(
                    r["metadata"]["repair_category"]
                    for r in map(json.loads, (dataset / f"{split}.jsonl").read_text().splitlines())
                    if r["metadata"]["task"] == "B"
                )
            )
            for split in ("train", "valid", "test")
        },
        "abstention_limit": (
            "300/1000 negative repairs (30%), not 10%; none in test. "
            "No held-out abstention evidence."
        ),
        "historical_schema_valid_definition": "JSON object only; not JSON Schema validation",
        "posthoc_shape_definition": "exact task target keys and basic types; not semantics",
        "compiler_gate": "host yara-python 4.5.4; compares CODE with 4.5.8 source fixture",
        "compiler_gate_limit": "not an exact-version 4.5.8 semantic oracle",
        "task_A": "complete typed IR already contains the answer; deterministic printer wins",
        "task_B": "controlled operator hole; complete typed IR still supplied",
        "task_C": "condition copy plus string summary and null attribution; facts not checked",
        "checkpoint_selection": "step-100 vs step-400 test comparison contaminated final split",
        "replay_status": "same exposed synthetic examples; no new independent generalization",
        "successor_training": False,
        "successor_reason": (
            "No demonstrated new deterministic semantic hole with independent oracle and "
            "leakage-resistant cohort. Unsupported serialization is a backend task."
        ),
    }
    (OUT / "audit.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v["by_task"] for k, v in reports.items()}, indent=2))


if __name__ == "__main__":
    main()
