"""Cold controlled workload matrix; never substitutes for unavailable real artifacts."""

from __future__ import annotations

import hashlib
import io
import json
import platform
import resource
import shutil
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

import psutil

from yaradec.production.discovery import detect_artifacts
from yaradec.production.models import Policy, Status
from yaradec.production.recovery import recover_artifact
from yaradec.production.storage import Store
from yaradec.verification.sandbox import status as sandbox_status


def quantiles(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    ordered = sorted(values)
    return {
        str(value): ordered[min(len(ordered) - 1, int(value * len(ordered)))]
        for value in (0.5, 0.95, 0.99)
    }


def wrap_zip(name: str, data: bytes) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return output.getvalue()


def corpus(count: int) -> dict[str, list[bytes]]:
    paths = sorted(Path("build/phase11/cold-corpus").glob("artifact-*.bin"))[:count]
    if len(paths) != count:
        raise RuntimeError("Phase 11 controlled cold corpus is unavailable")
    standalone = [path.read_bytes() for path in paths]
    unsupported = [value[:4] + b"\x14" + value[5:] for value in standalone]
    negative = [
        hashlib.sha256(f"phase12-negative-{index}".encode()).digest() * 32
        for index in range(count)
    ]
    embedded = [
        wrap_zip(f"package-{index:04d}/rules.nonstandard", value)
        for index, value in enumerate(standalone)
    ]
    return {
        "controlled_supported": standalone,
        "unsupported_version": unsupported,
        "non_yara": negative,
        "embedded_authorized_control": embedded,
    }


def measure(name: str, values: list[bytes], root: Path) -> dict[str, Any]:
    store_path = root / name
    if store_path.exists():
        shutil.rmtree(store_path)
    store = Store(store_path)
    identification: list[float] = []
    extraction_storage: list[float] = []
    decompilation: list[float] = []
    result_storage: list[float] = []
    statuses: Counter[str] = Counter()
    failures = 0
    process = psutil.Process()
    io_before = process.io_counters() if hasattr(process, "io_counters") else None
    cpu_before = time.process_time()
    started = time.monotonic()
    for data in values:
        tick = time.perf_counter()
        discovery = detect_artifacts(io.BytesIO(data), Policy())
        identification.append(time.perf_counter() - tick)
        statuses[str(discovery.status)] += 1
        candidates = [item for item in discovery.candidates if item.status == Status.SUPPORTED]
        tick = time.perf_counter()
        for candidate in candidates:
            store.put(candidate.data)
        extraction_storage.append(time.perf_counter() - tick)
        for candidate in candidates:
            tick = time.perf_counter()
            recovery = recover_artifact(candidate.data)
            decompilation.append(time.perf_counter() - tick)
            if recovery.status != "RECONSTRUCTED":
                failures += 1
            tick = time.perf_counter()
            store.put(json.dumps(recovery.to_dict(), sort_keys=True).encode())
            result_storage.append(time.perf_counter() - tick)
    elapsed = time.monotonic() - started
    io_after = process.io_counters() if hasattr(process, "io_counters") else None
    return {
        "workload": name,
        "inputs": len(values),
        "unique_sha256": len({hashlib.sha256(value).hexdigest() for value in values}),
        "seconds": elapsed,
        "inputs_per_second": len(values) / elapsed,
        "cpu_seconds": time.process_time() - cpu_before,
        "peak_process_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "storage_io_read_bytes": (
            io_after.read_bytes - io_before.read_bytes if io_before and io_after else None
        ),
        "storage_io_write_bytes": (
            io_after.write_bytes - io_before.write_bytes if io_before and io_after else None
        ),
        "status_counts": dict(statuses),
        "recovery_failures": failures,
        "latency_seconds": {
            "format_identification_and_extraction": quantiles(identification),
            "extracted_object_storage": quantiles(extraction_storage),
            "decompilation": quantiles(decompilation),
            "result_storage": quantiles(result_storage),
        },
    }


def main() -> None:
    output = Path("build/phase12/workload-matrix")
    output.mkdir(parents=True, exist_ok=True)
    groups = corpus(100)
    measurements = [measure(name, values, output) for name, values in groups.items()]
    mixed = [value for index in range(100) for value in (groups[name][index] for name in groups)]
    measurements.append(measure("mixed_controlled", mixed, output))
    sandbox = sandbox_status()
    report = {
        "schema": "yaradec.phase12-workload-matrix/v1",
        "date": "2026-11-26",
        "hardware": {
            "platform": platform.platform(),
            "logical_cpus": psutil.cpu_count(),
            "memory_bytes": psutil.virtual_memory().total,
        },
        "cold_cache": True,
        "measurements": measurements,
        "independent_artifacts": {
            "count": 0,
            "status": "NOT_RUN: no authorized Class A or B cohort available",
        },
        "concurrent_independent_users": {
            "count": 0,
            "status": "NOT_RUN: no actual external pilot participants",
        },
        "native_verification": {
            "status": "NOT_RUN: " + sandbox.category,
            "accepted_attestation": False,
        },
        "limitations": [
            "All measured inputs are Class C controlled artifacts or deterministic negatives.",
            "Format identification and in-memory extraction share one instrumented stage.",
            "No queue latency or external-user concurrency is represented in this direct matrix.",
            "Phase 11 cold/API results remain separate and unchanged.",
        ],
    }
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
