"""One job per process. Invoked by the supervisor; never by an HTTP handler."""

from __future__ import annotations

import io
import json
import resource
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from yaradec.production.discovery import detect_artifacts
from yaradec.production.models import Policy, Status
from yaradec.production.recovery import recover_artifact
from yaradec.production.storage import Store, atomic_write, read_regular


def execute(request: dict[str, Any]) -> dict[str, Any]:
    policy = Policy(**request["policy"])
    sys.setrecursionlimit(policy.max_recursion)
    resource.setrlimit(resource.RLIMIT_CPU, (policy.job_seconds, policy.job_seconds + 1))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (policy.memory_mb * 1024**2,) * 2)
    data = read_regular(Path(request["input"]), policy.max_input_bytes)
    store = Store(Path(request["store"]))
    parent = store.put(data)
    report = detect_artifacts(io.BytesIO(data), policy)
    results: list[dict[str, Any]] = []
    # Never accept partial discovery after an archive policy failure.
    if report.status not in (Status.LIMIT, Status.CONTAINER):
        for candidate in report.candidates:
            if candidate.status == Status.SUPPORTED:
                artifact = store.put(candidate.data)
                if request["mode"] != "analyze":
                    continue
                if any(r["artifact_id"] == artifact for r in results):
                    continue
                recovered = recover_artifact(candidate.data, candidate.backend or "", policy)
                if request["verify"] == "exact" and recovered.status == "RECONSTRUCTED":
                    from yaradec.production.native import verify_exact

                    recovered.verification = verify_exact(candidate.data, recovered, policy)
                results.append(recovered.to_dict())
    return {
        "schema": "yaradec.analysis/v1",
        "input_sha256": parent,
        "discovery": report.to_dict(),
        "recoveries": results,
        "policy": asdict(policy),
        "verify_requested": request["verify"],
        "status": report.status,
    }


def main() -> None:
    request = json.loads(Path(sys.argv[1]).read_bytes())
    try:
        result = execute(request)
    except (MemoryError, RecursionError):
        result = {"schema": "yaradec.analysis/v1", "status": "RESOURCE_LIMIT_EXCEEDED"}
    except Exception as exc:
        result = {
            "schema": "yaradec.analysis/v1",
            "status": "FAILED",
            "error_category": type(exc).__name__,
        }
    payload = json.dumps(result, ensure_ascii=True).encode()
    if len(payload) > request["policy"]["max_output_bytes"]:
        payload = b'{"schema":"yaradec.analysis/v1","status":"RESOURCE_LIMIT_EXCEEDED"}'
    atomic_write(Path(sys.argv[2]), payload)


if __name__ == "__main__":
    main()
