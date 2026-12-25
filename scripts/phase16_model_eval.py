"""Evaluate the local base or YaraDec-IR adapter with deterministic compiler gates."""

from __future__ import annotations

import argparse
import json
import resource
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import mlx.core as mx
from mlx_lm import generate, load
from mlx_lm.sample_utils import make_sampler

from yaradec.binary.format import CODE
from yaradec.binary.parser import parse_compiled_file
from yaradec.reconstruction.model_adapter import compile_and_compare_code

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = ROOT / "build/phase16/model/base/Qwen2.5-Coder-1.5B-Instruct-4bit"
DATASET = ROOT / "build/phase16/model/dataset"
SOURCE_DATASET = ROOT / "build/synthetic/seed-458-count-1000/dataset.jsonl"
COMPILED = ROOT / "build/synthetic/seed-458-count-1000/compiled"


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    with path.open() as stream:
        for line in stream:
            if line.strip():
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError(f"non-object record in {path}")
                values.append(value)
    return values


def select(records: list[dict[str, Any]], per_task: int) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    selected: list[dict[str, Any]] = []
    for record in records:
        task = str(record["metadata"]["task"])
        if counts[task] < per_task:
            selected.append(record)
            counts[task] += 1
    if counts != {"A": per_task, "B": per_task, "C": per_task}:
        raise ValueError(f"unbalanced evaluation selection: {counts}")
    return selected


def parse_output(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def source_records() -> dict[str, dict[str, Any]]:
    return {str(item["identifier"]): item for item in load_jsonl(SOURCE_DATASET)}


def compiled_identity(identifier: str, condition: str, source: dict[str, Any]) -> dict[str, Any]:
    original = str(source["recovered_condition"])
    candidate_source = str(source["recovered_source"]).replace(original, condition, 1)
    artifact = parse_compiled_file((COMPILED / f"{identifier}.yarc").read_bytes())
    compiled, identical, error = compile_and_compare_code(
        candidate_source,
        artifact.section(CODE).data,
    )
    return {"compiled": compiled, "condition_code_identical": identical, "error": error}


def validate(
    record: dict[str, Any], output: dict[str, Any] | None, sources: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    task = str(record["metadata"]["task"])
    target = json.loads(record["messages"][-1]["content"])
    result: dict[str, Any] = {
        "schema_valid": output is not None,
        "exact_target": output == target,
        "compiler_gate": None,
        "accepted": False,
    }
    if output is None:
        return result
    identifier = str(record["metadata"]["identifier"])
    source = sources[identifier]
    if task == "A" and isinstance(output.get("condition"), str):
        result["compiler_gate"] = compiled_identity(identifier, output["condition"], source)
        result["accepted"] = result["compiler_gate"]["condition_code_identical"]
    elif task == "B" and output.get("action") == "abstain":
        result["accepted"] = output == target
    elif task == "B" and output.get("action") == "replace" and isinstance(output.get("value"), str):
        prompt = json.loads(record["messages"][1]["content"].split("\n", 1)[1])
        candidate = str(prompt["partial_condition"]).replace("<HOLE>", output["value"], 1)
        result["compiler_gate"] = compiled_identity(identifier, candidate, source)
        result["accepted"] = result["compiler_gate"]["condition_code_identical"]
    elif task == "C":
        grounded = (
            output.get("condition") == source["recovered_condition"]
            and output.get("threat_attribution") is None
            and isinstance(output.get("summary"), str)
        )
        result["accepted"] = grounded
        result["grounded"] = grounded
    return result


def rss_bytes() -> int:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(value if sys.platform == "darwin" else value * 1024)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--adapter", type=Path)
    parser.add_argument("--per-task", type=int, default=10)
    parser.add_argument("--identifier")
    parser.add_argument("--task", choices=["A", "B", "C"])
    parser.add_argument("--max-tokens", type=int, default=160)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.per_task < 1 or args.per_task > 50:
        raise SystemExit("--per-task must be between 1 and 50")

    test_records = load_jsonl(DATASET / "test.jsonl")
    if args.identifier:
        held_out = [
            record
            for record in test_records
            if record["metadata"]["identifier"] == args.identifier
            and (args.task is None or record["metadata"]["task"] == args.task)
        ]
        if not held_out:
            raise SystemExit("requested held-out record was not found")
    else:
        held_out = select(test_records, args.per_task)
    sources = source_records()
    load_started = time.perf_counter()
    model, tokenizer = load(
        str(args.model),
        adapter_path=None if args.adapter is None else str(args.adapter),
    )
    load_seconds = time.perf_counter() - load_started
    sampler = make_sampler(temp=0.0)
    records: list[dict[str, Any]] = []
    for item in held_out:
        prompt = tokenizer.apply_chat_template(
            item["messages"][:-1], add_generation_prompt=True, tokenize=False
        )
        prompt_tokens = len(tokenizer.encode(prompt))
        started = time.perf_counter()
        text = generate(
            model,
            tokenizer,
            prompt=prompt,
            max_tokens=args.max_tokens,
            sampler=sampler,
            verbose=False,
        ).strip()
        seconds = time.perf_counter() - started
        output_tokens = len(tokenizer.encode(text))
        validation = validate(item, parse_output(text), sources)
        records.append(
            {
                "identifier": item["metadata"]["identifier"],
                "structure": item["metadata"]["structure"],
                "task": item["metadata"]["task"],
                "prompt_tokens": prompt_tokens,
                "output_tokens": output_tokens,
                "seconds": seconds,
                "tokens_per_second": output_tokens / seconds if seconds else 0.0,
                "output": text,
                "target": item["messages"][-1]["content"],
                **validation,
            }
        )
    task_metrics = {
        task: aggregate([record for record in records if record["task"] == task])
        for task in ("A", "B", "C")
    }
    report = {
        "schema": "yaradec.ir-model-evaluation/v1",
        "model_path": str(args.model),
        "adapter_path": None if args.adapter is None else str(args.adapter),
        "generation": {"temperature": 0.0, "max_tokens": args.max_tokens},
        "load_seconds": load_seconds,
        "mlx_peak_memory_bytes": mx.get_peak_memory(),
        "process_peak_rss_bytes": rss_bytes(),
        "examples": len(records),
        "metrics": aggregate(records),
        "by_task": task_metrics,
        "records": records,
        "formal_equivalence": False,
        "public_artifacts_used": False,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("examples", "metrics", "by_task")}, indent=2))


def aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    count = len(records)
    return {
        "examples": count,
        "schema_valid": sum(record["schema_valid"] for record in records),
        "exact_target": sum(record["exact_target"] for record in records),
        "accepted": sum(record["accepted"] for record in records),
        "compiler_checked": sum(record["compiler_gate"] is not None for record in records),
        "compiler_identical": sum(
            record["compiler_gate"] is not None
            and record["compiler_gate"]["condition_code_identical"]
            for record in records
        ),
        "mean_seconds": sum(record["seconds"] for record in records) / count if count else 0,
        "mean_tokens_per_second": (
            sum(record["tokens_per_second"] for record in records) / count if count else 0
        ),
    }


if __name__ == "__main__":
    main()
