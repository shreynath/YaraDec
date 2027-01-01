"""Audit one scratch checkpoint with bounded decoding and bytecode verification."""

from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import mlx.core as mx  # noqa: E402

from yaradec.scratch_model import (  # noqa: E402
    RawYaraTransformer,
    ScratchConditionModel,
    ScratchModelError,
)
from yaradec.training.decoding_constraints import constraint_manifest  # noqa: E402
from yaradec.training.resources import configure_mlx_limits, exclusive_mlx_job  # noqa: E402


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _split_rows(
    rows: list[dict[str, Any]], strategy: str = "within-structure-70-15-15"
) -> dict[str, list[dict[str, Any]]]:
    if strategy == "original":
        return {
            name: sorted(
                [row for row in rows if row["split"] == label],
                key=lambda item: str(item["identifier"]),
            )
            for name, label in (("validation", "valid"), ("test", "test"))
        }
    if strategy != "within-structure-70-15-15":
        raise ValueError(f"unsupported split strategy: {strategy}")
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[str(row["structure"])].append(row)
    splits: dict[str, list[dict[str, Any]]] = {"validation": [], "test": []}
    for group in grouped.values():
        ordered = sorted(group, key=lambda item: str(item["identifier"]))
        train_end = int(len(ordered) * 0.70)
        valid_end = train_end + int(len(ordered) * 0.15)
        splits["validation"].extend(ordered[train_end:valid_end])
        splits["test"].extend(ordered[valid_end:])
    for values in splits.values():
        values.sort(key=lambda item: str(item["identifier"]))
    return splits


def _checkpoint_model(
    config: dict[str, Any], weights: Path, parameters: int
) -> ScratchConditionModel:
    model = ScratchConditionModel.__new__(ScratchConditionModel)
    model.bundle = weights.parent
    model.config = config
    model.training = config["training"]
    model.manifest = {"name": config["name"], "parameters": parameters}
    model.model = RawYaraTransformer(config["model"])
    model.model.load_weights(str(weights))
    mx.eval(model.model.parameters())
    return model


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--beam-width", type=int, choices=range(1, 9), default=8)
    parser.add_argument("--validation-only", action="store_true")
    parser.add_argument(
        "--corpus", type=Path, help="independent challenge corpus; cannot qualify export"
    )
    parser.add_argument(
        "--evaluation-spec", type=Path, help="separate replay or structural evaluation"
    )
    parser.add_argument(
        "--identifiers", nargs="+", help="development probe only; cannot qualify export"
    )
    args = parser.parse_args()
    if args.validation_only and (args.corpus or args.identifiers):
        parser.error("--validation-only cannot be combined with corpus or identifier probes")

    config = json.loads(args.config.read_text())
    weights = args.checkpoint / "model.safetensors"
    state_path = args.checkpoint / "state.json"
    run_path = args.checkpoint.parent.parent / "run.json"
    if not weights.is_file() or not state_path.is_file() or not run_path.is_file():
        raise ValueError("checkpoint is missing weights, state, or run metadata")
    state = json.loads(state_path.read_text())
    run = json.loads(run_path.read_text())
    parameters = int(run["parameters"])
    dataset = ROOT / str(config["dataset"])
    compiled_root = ROOT / str(config["compiled_directory"])
    split_strategy = config.get("split_strategy", "original")
    if args.corpus and args.evaluation_spec:
        parser.error("--corpus and --evaluation-spec are mutually exclusive")
    if args.evaluation_spec:
        spec = json.loads(args.evaluation_spec.read_text())
        if spec.get("schema") != "yaradec.scratch-evaluation/v1":
            raise ValueError("unsupported evaluation specification")
        dataset = ROOT / spec["dataset"]
        compiled_root = ROOT / spec["compiled_directory"]
        split_strategy = spec.get("split_strategy", "original")
    if args.corpus:
        dataset = args.corpus / "dataset.jsonl"
        compiled_root = args.corpus / "compiled"
    rows = [json.loads(line) for line in dataset.read_text().splitlines() if line]
    splits = {"test": rows} if args.corpus else _split_rows(rows, split_strategy)
    if args.validation_only:
        if not splits.get("validation"):
            raise ValueError("validation-only evaluation requires nonempty validation rows")
        splits = {"validation": splits["validation"]}
    if args.identifiers:
        available = {str(row["identifier"]) for values in splits.values() for row in values}
        if set(args.identifiers) - available:
            raise ValueError("probe identifiers must belong to validation or test")
        splits = {
            name: [row for row in values if row["identifier"] in args.identifiers]
            for name, values in splits.items()
        }
    model = _checkpoint_model(config, weights, parameters)
    policy = constraint_manifest(config["training"])
    decoding_limits = {
        "decoding_constraints": policy,
        "maximum_decoding_passes": policy.get("maximum_decoding_passes", 1),
        "maximum_candidate_verifications": policy.get("maximum_decoding_passes", 1)
        * (args.beam_width + 1),
    }
    began = time.monotonic()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    journal = args.output.with_suffix(".events.jsonl")
    if args.output.exists() or journal.exists():
        raise FileExistsError("refusing to overwrite an existing audit or journal")
    header = {
        "event": "start",
        **decoding_limits,
        "checkpoint": str(args.checkpoint.resolve()),
        "weights_sha256": _sha256(weights),
        "dataset_sha256": _sha256(dataset),
        "config_sha256": _sha256(args.config),
        "beam_width": args.beam_width,
        "expected_counts": {name: len(values) for name, values in splits.items()},
        "partial_probe": bool(args.identifiers),
        "validation_only": args.validation_only,
        "evaluation_spec_sha256": None
        if not args.evaluation_spec
        else _sha256(args.evaluation_spec),
    }
    journal.write_text(json.dumps(header) + "\n")
    report_splits: dict[str, Any] = {}
    latencies: list[float] = []
    for split, split_rows in splits.items():
        totals: dict[str, int] = defaultdict(int)
        exact: dict[str, int] = defaultdict(int)
        accepted: dict[str, int] = defaultdict(int)
        ranks: dict[int, int] = defaultdict(int)
        failures: list[dict[str, object]] = []
        for index, row in enumerate(split_rows, start=1):
            identifier = str(row["identifier"])
            structure = str(row["structure"])
            target = str(row["recovered_condition"])
            compiled = (compiled_root / f"{identifier}.yarc").read_bytes()
            if hashlib.sha256(compiled).hexdigest() != row["compiled_sha256"]:
                raise ValueError(f"compiled hash mismatch: {identifier}")
            totals[structure] += 1
            case_started = time.monotonic()
            try:
                proposal = model.propose(compiled, beam_width=args.beam_width)
            except (OSError, ScratchModelError, ValueError) as exc:
                proposal = None
                error = f"{type(exc).__name__}: {exc}"
            else:
                error = proposal.compile_error
                ranks[proposal.candidate_rank] += proposal.accepted
            generated = "" if proposal is None else proposal.condition
            is_accepted = proposal is not None and proposal.accepted
            latency = time.monotonic() - case_started
            latencies.append(latency)
            exact[structure] += generated == target
            accepted[structure] += is_accepted
            with journal.open("a", encoding="utf-8") as stream:
                stream.write(
                    json.dumps(
                        {
                            "event": "case",
                            "split": split,
                            "identifier": identifier,
                            "structure": structure,
                            "target": target,
                            "generated": generated,
                            "exact": generated == target,
                            "accepted": is_accepted,
                            "candidate_rank": None if proposal is None else proposal.candidate_rank,
                            "error": error,
                            "inference_and_verification_seconds": latency,
                        }
                    )
                    + "\n"
                )
            if (generated != target or not is_accepted) and len(failures) < 50:
                failure = {
                    "identifier": identifier,
                    "structure": structure,
                    "target": target,
                    "generated": generated,
                    "accepted": is_accepted,
                    "error": error,
                }
                failures.append(failure)
                print(
                    json.dumps({"event": "failure", "split": split, **failure}),
                    flush=True,
                )
            if index % 100 == 0:
                print(
                    json.dumps(
                        {
                            "event": "progress",
                            "split": split,
                            "completed": index,
                            "total": len(split_rows),
                            "exact": sum(exact.values()),
                            "accepted": sum(accepted.values()),
                        }
                    ),
                    flush=True,
                )
        report_splits[split] = {
            "total": sum(totals.values()),
            "exact": sum(exact.values()),
            "accepted": sum(accepted.values()),
            "accepted_candidate_ranks": {str(rank): count for rank, count in sorted(ranks.items())},
            "by_structure": {
                structure: {
                    "total": total,
                    "exact": exact[structure],
                    "accepted": accepted[structure],
                }
                for structure, total in sorted(totals.items())
            },
            "failures": failures,
        }

    report = {
        "schema": "yaradec.scratch-checkpoint-probe/v1"
        if args.identifiers or args.corpus or args.evaluation_spec or args.validation_only
        else "yaradec.scratch-checkpoint-audit/v1",
        "complete": True,
        **decoding_limits,
        "name": config["name"],
        "checkpoint": str(args.checkpoint.resolve()),
        "checkpoint_epoch": int(state["epoch"]),
        "parameters": parameters,
        "beam_width": args.beam_width,
        "source_exposed_to_inference": False,
        "validation_only": args.validation_only,
        "config_sha256": _sha256(args.config),
        "weights_sha256": _sha256(weights),
        "dataset_sha256": _sha256(dataset),
        "evaluation_spec_sha256": None
        if not args.evaluation_spec
        else _sha256(args.evaluation_spec),
        "elapsed_seconds": time.monotonic() - began,
        "inference_and_verification_seconds": {
            "median": statistics.median(latencies) if latencies else None,
            "max": max(latencies) if latencies else None,
        },
        "mlx_peak_memory_bytes": int(mx.get_peak_memory()),
        **report_splits,
    }
    rendered = json.dumps(report, indent=2) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered)
    with journal.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"event": "complete", "report": str(args.output)}) + "\n")
    print(rendered, end="")
    complete = all(
        report[split]["exact"] == report[split]["accepted"] == report[split]["total"]
        for split in splits
    )
    return 0 if complete else 2


if __name__ == "__main__":
    with exclusive_mlx_job(ROOT):
        configure_mlx_limits(mx)
        raise SystemExit(main())
