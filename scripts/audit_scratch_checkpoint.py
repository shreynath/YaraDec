"""Audit one scratch checkpoint with bounded decoding and bytecode verification."""

from __future__ import annotations

import argparse
import hashlib
import json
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


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _split_rows(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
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
    args = parser.parse_args()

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
    rows = [json.loads(line) for line in dataset.read_text().splitlines() if line]
    splits = _split_rows(rows)
    model = _checkpoint_model(config, weights, parameters)
    began = time.monotonic()
    report_splits: dict[str, Any] = {}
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
            totals[structure] += 1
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
            exact[structure] += generated == target
            accepted[structure] += is_accepted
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
            "accepted_candidate_ranks": {
                str(rank): count for rank, count in sorted(ranks.items())
            },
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
        "schema": "yaradec.scratch-checkpoint-audit/v1",
        "name": config["name"],
        "checkpoint": str(args.checkpoint.resolve()),
        "checkpoint_epoch": int(state["epoch"]),
        "parameters": parameters,
        "beam_width": args.beam_width,
        "source_exposed_to_inference": False,
        "config_sha256": _sha256(args.config),
        "weights_sha256": _sha256(weights),
        "dataset_sha256": _sha256(dataset),
        "elapsed_seconds": time.monotonic() - began,
        **report_splits,
    }
    rendered = json.dumps(report, indent=2) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered)
    print(rendered, end="")
    complete = all(
        report[split]["exact"]
        == report[split]["accepted"]
        == report[split]["total"]
        for split in ("validation", "test")
    )
    return 0 if complete else 2


if __name__ == "__main__":
    raise SystemExit(main())
