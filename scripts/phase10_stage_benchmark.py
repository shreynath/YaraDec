"""Bounded stage measurements over controlled inputs; not a real-artifact cohort."""

from __future__ import annotations

import gzip
import io
import json
import random
import tempfile
import time
import zipfile
from collections import Counter
from pathlib import Path

from yaradec.production.discovery import detect_artifacts
from yaradec.production.models import Policy, Status
from yaradec.production.recovery import recover_artifact
from yaradec.production.runner import batch
from yaradec.production.storage import Store


def stats(values: list[float]) -> dict:
    values = sorted(values)
    return {str(q): values[min(len(values) - 1, int(q * len(values)))] for q in (0.5, 0.95, 0.99)}


def zipped(members: dict[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return stream.getvalue()


def main() -> None:
    output = Path("build/phase10/stage-bench")
    output.mkdir(parents=True, exist_ok=True)
    compiled = Path("tests/fixtures/production_namespaced.yarc").read_bytes()
    rng = random.Random(10)
    inputs = {
        "standalone": compiled,
        "nested": zipped({"nested.gz": gzip.compress(compiled)}),
        "large-parent": zipped({"padding.bin": rng.randbytes(16 * 1024 * 1024), "rules": compiled}),
        "ordinary": b"ordinary document" * 1024,
        "unsupported": b"7z\xbc\xaf\x27\x1c" + bytes(100),
        "ambiguous": b"prefix" + compiled,
    }
    report = {
        "cohort": "controlled laboratory data",
        "unique_compiled_payloads": 1,
        "native_verification": False,
        "stages": {},
    }
    with tempfile.TemporaryDirectory(prefix="yaradec-stages-") as scratch:
        root = Path(scratch)
        store = Store(root / "store")
        for label, data in inputs.items():
            discovery_times = []
            extraction_times = []
            recovery_times = []
            cpu_start = time.process_time()
            wall_start = time.monotonic()
            for _ in range(10):
                begin = time.monotonic()
                found = detect_artifacts(io.BytesIO(data), Policy())
                discovery_times.append(time.monotonic() - begin)
                for candidate in found.candidates:
                    if candidate.status != Status.SUPPORTED:
                        continue
                    begin = time.monotonic()
                    store.put(candidate.data)
                    extraction_times.append(time.monotonic() - begin)
                    begin = time.monotonic()
                    recovered = recover_artifact(candidate.data)
                    recovery_times.append(time.monotonic() - begin)
                    assert recovered.status == "RECONSTRUCTED"
            elapsed = time.monotonic() - wall_start
            report["stages"][label] = {
                "bytes": len(data),
                "repetitions": 10,
                "status": found.status,
                "discovery_latency_seconds": stats(discovery_times),
                "discovery_inputs_per_second": 10 / sum(discovery_times),
                "cas_put_latency_seconds": stats(extraction_times) if extraction_times else None,
                "recovery_latency_seconds": stats(recovery_times) if recovery_times else None,
                "cpu_seconds": time.process_time() - cpu_start,
                "wall_seconds": elapsed,
            }
        paths = []
        for label, data in inputs.items():
            path = root / label
            path.write_bytes(data)
            paths.append(path)
        started = time.monotonic()
        results = list(
            batch(
                (paths[i % len(paths)] for i in range(100)), root / "batch", workers=2, resume=False
            )
        )
        elapsed = time.monotonic() - started
        report["mixed_batch"] = {
            "submissions": 100,
            "unique_parent_files": len(paths),
            "workers": 2,
            "seconds": elapsed,
            "inputs_per_second": 100 / elapsed,
            "statuses": dict(Counter(r["status"] for r in results)),
            "latency_seconds": stats([r["duration_seconds"] for r in results]),
            "peak_worker_rss_bytes": max(
                (rec["peak_rss_bytes"] for r in results for rec in r.get("recoveries", [])),
                default=0,
            ),
        }
    report["notes"] = [
        (
            "Stage timings run directly on trusted generated data; supervised mixed batch "
            "is measured separately."
        ),
        (
            "CAS put includes deduplication after first iteration; not an isolated S3 "
            "bandwidth benchmark."
        ),
        (
            "CPU seconds measure this process; distributed pool CPU efficiency and exact "
            "verification throughput remain unmeasured."
        ),
    ]
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
