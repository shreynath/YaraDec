"""Evaluate one exported scratch model on a source-hidden compiled corpus."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import mlx.core as mx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from yaradec.scratch_model import ScratchConditionModel, ScratchModelError  # noqa: E402
from yaradec.training.resources import configure_mlx_limits, exclusive_mlx_job  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--beam-width", type=int, choices=range(1, 9), default=8)
    args = parser.parse_args()

    rows = [
        json.loads(line)
        for line in (args.corpus / "dataset.jsonl").read_text().splitlines()
        if line.strip()
    ]
    if args.limit is not None:
        rows = rows[: args.limit]
    model = ScratchConditionModel(args.bundle)
    totals: dict[str, int] = defaultdict(int)
    exact: dict[str, int] = defaultdict(int)
    accepted: dict[str, int] = defaultdict(int)
    failures: list[dict[str, Any]] = []
    began = time.monotonic()
    for index, row in enumerate(rows, start=1):
        structure = str(row["structure"])
        identifier = str(row["identifier"])
        compiled = (args.corpus / "compiled" / f"{identifier}.yarc").read_bytes()
        target = str(row["recovered_condition"])
        totals[structure] += 1
        try:
            proposal = model.propose(compiled, beam_width=args.beam_width)
            generated = proposal.condition
        except (OSError, ScratchModelError, ValueError) as exc:
            generated = ""
            proposal = None
            error = f"{type(exc).__name__}: {exc}"
        else:
            error = proposal.compile_error
        exact[structure] += generated == target
        accepted[structure] += proposal is not None and proposal.accepted
        failed = generated != target or proposal is None or not proposal.accepted
        if failed and len(failures) < 50:
            failures.append(
                {
                    "identifier": identifier,
                    "structure": structure,
                    "target": target,
                    "generated": generated,
                    "accepted": proposal is not None and proposal.accepted,
                    "error": error,
                }
            )
        if index % 100 == 0:
            print(
                json.dumps(
                    {
                        "event": "progress",
                        "completed": index,
                        "total": len(rows),
                        "exact": sum(exact.values()),
                        "accepted": sum(accepted.values()),
                    }
                ),
                flush=True,
            )

    report = {
        "schema": "yaradec.scratch-condition-evaluation/v1",
        "bundle": str(args.bundle),
        "corpus": str(args.corpus),
        "source_exposed_to_inference": False,
        "beam_width": args.beam_width,
        "total": sum(totals.values()),
        "exact": sum(exact.values()),
        "accepted": sum(accepted.values()),
        "elapsed_seconds": time.monotonic() - began,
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
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(rendered, end="")
    return 0 if report["exact"] == report["total"] == report["accepted"] else 2


if __name__ == "__main__":
    with exclusive_mlx_job(ROOT):
        configure_mlx_limits(mx)
        raise SystemExit(main())
