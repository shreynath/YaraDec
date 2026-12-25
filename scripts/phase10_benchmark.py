"""Executed local production benchmark; never updates historical reports."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import time
from collections import Counter
from pathlib import Path

from yaradec.production.runner import batch
from yaradec.production.storage import engine_fingerprint


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--count", type=int, default=100)
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--submissions", type=int)
    p.add_argument("--warm-only", action="store_true")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    paths = []
    seen = set()
    for path in sorted(
        Path("build/phase9/holdout/frozen-phase8-first-pass").glob("*/compiled/*.yarc")
    ):
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        if sha not in seen:
            seen.add(sha)
            paths.append(path)
        if len(paths) == args.count:
            break
    paths = [paths[i % len(paths)] for i in range(args.submissions or len(paths))]
    out = args.output or Path(f"build/phase10/bench-{args.count}-{args.workers}")
    engine_before = engine_fingerprint()
    out.mkdir(parents=True, exist_ok=True)
    records = []
    if args.warm_only:
        list(batch(paths[:1], out / "store", workers=1))
    for cycle in range(args.repeat):
        start = time.monotonic()
        latencies = []
        counts = Counter()
        peak = 0
        with (out / f"cycle-{cycle}.jsonl").open("w") as stream:
            for result in batch(
                paths, out / "store", workers=args.workers, resume=cycle != 0 or args.warm_only
            ):
                counts[result["status"]] += 1
                counts["cache_hits"] += result.get("cache_hit", False)
                for recovery in result.get("recoveries", []):
                    counts["recovery_" + recovery["status"]] += 1
                latencies.append(result["duration_seconds"])
                peak = max(
                    peak,
                    max((r["peak_rss_bytes"] for r in result.get("recoveries", [])), default=0),
                )
                stream.write(
                    json.dumps(
                        {
                            k: result[k]
                            for k in ("status", "input_sha256", "duration_seconds", "cache_hit")
                        }
                    )
                    + "\n"
                )
        elapsed = time.monotonic() - start
        latencies.sort()
        records.append(
            {
                "cycle": cycle,
                "inputs": len(paths),
                "unique_inputs": len(seen),
                "workers": args.workers,
                "elapsed_seconds": elapsed,
                "inputs_per_second": len(paths) / elapsed,
                "counts": dict(counts),
                "latency_seconds": {
                    str(q): latencies[min(len(latencies) - 1, int(q * len(latencies)))]
                    for q in (0.5, 0.95, 0.99)
                },
                "peak_worker_rss_bytes": peak,
                "native_verification": False,
                "cache_latency_note": (
                    "warm durations measure actual retrieval; cold durations measure service"
                ),
                "engine_unchanged": engine_before == engine_fingerprint(),
                "engine_fingerprint": engine_before,
            }
        )
        (out / "report.json").write_text(
            json.dumps({"platform": platform.platform(), "runs": records}, indent=2) + "\n"
        )
        print(json.dumps(records[-1]), flush=True)


if __name__ == "__main__":
    main()
