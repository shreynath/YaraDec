"""Cold unique-artifact benchmark with explicit stage and deduplication evidence."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import resource
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psutil
import yara

from yaradec.production.discovery import detect_artifacts
from yaradec.production.models import Policy, Status
from yaradec.production.recovery import recover_artifact
from yaradec.production.runner import batch
from yaradec.production.storage import Store, atomic_write, engine_fingerprint


def quantiles(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    return {
        str(value): ordered[min(len(ordered) - 1, int(value * len(ordered)))]
        for value in (0.5, 0.95, 0.99)
    }


def timed(function: Callable[[], Any]) -> tuple[Any, float]:
    started = time.perf_counter()
    return function(), time.perf_counter() - started


def generate(root: Path, count: int) -> tuple[list[Path], dict[str, Any]]:
    root.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    compile_latencies = []
    started = time.monotonic()
    for index in range(count):
        path = root / f"artifact-{index:06d}.bin"
        if not path.exists():
            token = f"phase11-token-{index:06d}"
            source = (
                f'rule phase11_unique_{index:06d} {{ strings: $a = "{token}" '
                f"condition: $a and filesize < {1024 + index % 4096} }}"
            )
            compiled, elapsed = timed(lambda: yara.compile(source=source))
            compiled.save(str(path))
            compile_latencies.append(elapsed)
            if index < 100:
                (root / f"source-{index:06d}.yar").write_text(source + "\n")
        paths.append(path)
    hashes = [hashlib.sha256(path.read_bytes()).hexdigest() for path in paths]
    if len(set(hashes)) != count:
        raise RuntimeError("generated artifact cohort is not SHA-256 unique")
    return paths, {
        "count": count,
        "unique_sha256": len(set(hashes)),
        "generator": "controlled yara-python/libyara 4.5.4; not independently acquired",
        "new_compilations": len(compile_latencies),
        "generation_seconds": time.monotonic() - started,
        "compile_latency_seconds": quantiles(compile_latencies) if compile_latencies else None,
        "hash_manifest_sha256": hashlib.sha256("\n".join(hashes).encode()).hexdigest(),
    }


def direct_stages(paths: list[Path], output: Path) -> dict[str, Any]:
    store = Store(output / "stage-store")
    stages: dict[str, list[float]] = {
        "read_and_hash": [],
        "identification": [],
        "extraction_cas": [],
        "decompilation": [],
        "result_storage": [],
    }
    failures = 0
    cpu_started = time.process_time()
    io_counter = getattr(psutil.Process(), "io_counters", None)
    io_started = io_counter() if io_counter else None
    wall_started = time.monotonic()
    for path in paths:
        def read_and_hash() -> tuple[bytes, str]:
            data = path.read_bytes()
            return data, hashlib.sha256(data).hexdigest()

        (data, sha), elapsed = timed(read_and_hash)
        stages["read_and_hash"].append(elapsed)
        report, elapsed = timed(lambda: detect_artifacts(io.BytesIO(data), Policy()))
        stages["identification"].append(elapsed)
        candidates = [item for item in report.candidates if item.status == Status.SUPPORTED]
        if report.status != Status.SUPPORTED or len(candidates) != 1:
            failures += 1
            continue
        candidate = candidates[0]
        artifact_id, elapsed = timed(lambda: store.put(candidate.data))
        stages["extraction_cas"].append(elapsed)
        recovered, elapsed = timed(lambda: recover_artifact(candidate.data))
        stages["decompilation"].append(elapsed)
        if recovered.status != "RECONSTRUCTED" or artifact_id != recovered.artifact_id:
            failures += 1
        payload = json.dumps(recovered.to_dict(), sort_keys=True).encode()
        _, elapsed = timed(lambda: store.put(payload))
        stages["result_storage"].append(elapsed)
        if sha != hashlib.sha256(data).hexdigest():
            failures += 1
    io_finished = io_counter() if io_counter else None
    elapsed = time.monotonic() - wall_started
    return {
        "inputs": len(paths),
        "seconds": elapsed,
        "inputs_per_second": len(paths) / elapsed,
        "cpu_seconds": time.process_time() - cpu_started,
        "peak_process_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "process_io_read_bytes": (
            io_finished.read_bytes - io_started.read_bytes
            if io_started is not None and io_finished is not None
            else None
        ),
        "process_io_write_bytes": (
            io_finished.write_bytes - io_started.write_bytes
            if io_started is not None and io_finished is not None
            else None
        ),
        "failures": failures,
        "latency_seconds": {name: quantiles(values) for name, values in stages.items()},
        "exact_compilation": "not run in direct stage",
        "structural_equivalence": "not run",
        "native_runtime_verification": "blocked: attested runsc host unavailable",
    }


def supervised(paths: list[Path], output: Path, workers: int) -> dict[str, Any]:
    store = output / f"workers-{workers}"
    if store.exists():
        shutil.rmtree(store)
    started = time.monotonic()
    cpu_started = time.process_time()
    results = list(batch(paths, store, workers=workers, resume=False))
    elapsed = time.monotonic() - started
    latencies = [item["duration_seconds"] for item in results]
    return {
        "workers": workers,
        "inputs": len(paths),
        "seconds": elapsed,
        "inputs_per_second": len(paths) / elapsed,
        "coordinator_cpu_seconds": time.process_time() - cpu_started,
        "latency_seconds": quantiles(latencies),
        "failures": sum(item["status"] != Status.SUPPORTED for item in results),
        "cache_hits": sum(bool(item.get("cache_hit")) for item in results),
        "peak_worker_rss_bytes": max(
            (
                recovery["peak_rss_bytes"]
                for item in results
                for recovery in item.get("recoveries", [])
            ),
            default=0,
        ),
    }


def exact_compile_sample(corpus: Path, output: Path) -> dict[str, Any]:
    target = output / "exact-compiled"
    target.mkdir(parents=True, exist_ok=True)
    command = (
        "set -eu; for source in /corpus/source-*.yar; do "
        "name=$(basename \"$source\" .yar); yarac \"$source\" \"/output/$name.yarc\"; done"
    )
    started = time.monotonic()
    completed = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--entrypoint", "/bin/sh", "--tmpfs", "/tmp:size=32m,mode=1777",
            "--mount", f"type=bind,src={corpus.resolve()},dst=/corpus,readonly",
            "--mount", f"type=bind,src={target.resolve()},dst=/output",
            "yaradec-native-sandbox:4.5.8-phase11", "-c", command,
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    elapsed = time.monotonic() - started
    # The image has a fixed entrypoint; an unsuccessful sample is recorded, never hidden.
    return {
        "attempted": 100,
        "completed": len(list(target.glob("*.yarc"))),
        "seconds": elapsed,
        "returncode": completed.returncode,
        "note": "trusted controlled compilation sample; not runsc isolation evidence",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=10000)
    parser.add_argument("--output", type=Path, default=Path("build/phase11/cold-benchmark"))
    args = parser.parse_args()
    if args.count < 100 or args.count > 10000:
        raise SystemExit("count must be 100..10000")
    args.output.mkdir(parents=True, exist_ok=True)
    engine = engine_fingerprint()
    paths, cohort = generate(Path("build/phase11/cold-corpus"), args.count)
    report: dict[str, Any] = {
        "schema": "yaradec.cold-unique-benchmark/v1",
        "platform": platform.platform(),
        "logical_cpus": psutil.cpu_count(),
        "memory_bytes": psutil.virtual_memory().total,
        "engine_fingerprint": engine,
        "cohort": cohort,
        "direct_stages": direct_stages(paths, args.output),
        "worker_scaling": [],
    }
    scale_count = min(250, len(paths))
    for workers in (1, 2, 4, 8):
        report["worker_scaling"].append(
            supervised(paths[:scale_count], args.output / "scaling", workers)
        )
        atomic_write(args.output / "report.json", json.dumps(report, indent=2).encode() + b"\n")
    report["worker_scaling"].append(
        {"workers": 16, "status": "NOT_RUN", "reason": "14 logical CPUs; runner safety cap is 8"}
    )
    report["cold_supervised_10000"] = supervised(paths, args.output / "full", 2)
    report["exact_compile_sample"] = exact_compile_sample(
        Path("build/phase11/cold-corpus"), args.output
    )
    report["engine_unchanged"] = engine == engine_fingerprint()
    report["limitations"] = [
        "Controlled unique 4.5.4 compiler outputs are not independently acquired artifacts.",
        "Queue latency is measured by the separate deployed API workload.",
        "Complete native verification throughput is blocked until runsc is demonstrated.",
        "Process I/O counters may omit filesystem cache and child-process I/O.",
    ]
    atomic_write(args.output / "report.json", json.dumps(report, indent=2).encode() + b"\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
