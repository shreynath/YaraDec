"""Authorized provenance-manifest evaluation, separate from laboratory benchmarks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from yaradec.production.runner import analyze_file

REQUIRED = {
    "path",
    "source",
    "collected_at",
    "authorization",
    "redistribution",
    "source_ground_truth",
    "independently_compiled",
    "sha256",
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    with args.manifest.open() as stream, (args.output / "evaluation.jsonl").open("w") as output:
        for index, line in enumerate(stream):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if not REQUIRED.issubset(record) or record["independently_compiled"] is not True:
                    raise ValueError("missing provenance or not independently compiled")
                if not record["authorization"] or not record["source"]:
                    raise ValueError("authorization and source must be supplied")
                path = Path(record["path"])
                if not path.is_absolute():
                    path = args.manifest.parent / path
                # The production runner handles size, file type, symlinks and resource limits.
                result = analyze_file(path, args.output / "private-store")
                if result.get("input_sha256") != record["sha256"]:
                    raise ValueError("supplied acquisition hash does not match input")
                row = {
                    "record": index,
                    "provenance": record,
                    "result_id": result.get("result_id"),
                    "discovery": result.get("discovery"),
                    "recoveries": [
                        {
                            "artifact_id": r["artifact_id"],
                            "status": r["status"],
                            "verification": r["verification"],
                        }
                        for r in result.get("recoveries", [])
                    ],
                    "manual_review_required": True,
                }
            except (ValueError, OSError, KeyError) as exc:
                row = {
                    "record": index,
                    "status": "ACQUISITION_REJECTED",
                    "category": type(exc).__name__,
                    "detail": str(exc),
                }
            output.write(json.dumps(row) + "\n")
            output.flush()


if __name__ == "__main__":
    main()
