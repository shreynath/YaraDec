"""Phase 12 fault recovery on the owned loopback Compose deployment."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
import urllib.error
from pathlib import Path

from yaradec.sdk import YaraDecClient

COMPOSE = [
    "docker",
    "compose",
    "--env-file",
    "build/phase10/deployment.env",
    "-f",
    "deploy/compose/compose.yaml",
]


def compose(*arguments: str) -> None:
    subprocess.run(COMPOSE + list(arguments), check=True, capture_output=True, timeout=45)


def main() -> None:
    client = YaraDecClient(
        "http://127.0.0.1:8745", Path("build/phase10/api-token").read_text().strip()
    )
    paths = [
        path
        for path in Path("build/phase9/holdout/frozen-phase8-first-pass").glob(
            "*/compiled/*.yarc"
        )
        if hashlib.sha256(path.read_bytes()).hexdigest()
        == "9e37281c0ef646c4e64f5a25fc1eb68fa00d6bf6df8f1528a960e6ba3d1f5bbc"
    ]
    if not paths:
        raise RuntimeError("known controlled slow artifact is unavailable")
    checks: dict[str, bool] = {}
    started = time.monotonic()
    job = client.submit(paths[0])
    deadline = time.monotonic() + 20
    while client.status(job.id).status != "RUNNING":
        if time.monotonic() >= deadline:
            raise TimeoutError("worker did not claim the controlled job")
        time.sleep(0.1)
    compose("kill", "-s", "SIGKILL", "worker")
    compose("start", "worker")
    result = client.wait(job.id, timeout=120, poll_seconds=1)
    state = client._request("GET", "/v1/analyses/" + job.id)
    checks["recovery_worker_sigkill_recovered"] = (
        result.data["recoveries"][0]["status"] == "RECONSTRUCTED"
    )
    checks["expired_lease_retried"] = state["attempts"] >= 2
    compose("restart", "api")
    for _ in range(40):
        try:
            if client.status(job.id).status == "COMPLETED":
                break
        except Exception:
            time.sleep(0.5)
    checks["api_restart_preserved_result"] = client.result(job.id).data == result.data
    compose("stop", "objects")
    try:
        try:
            client._request("GET", "/health/ready")
            checks["object_outage_not_ready"] = False
        except urllib.error.HTTPError as exc:
            checks["object_outage_not_ready"] = exc.code == 503
    finally:
        compose("start", "objects")
    for _ in range(40):
        try:
            if client.result(job.id).data["input_sha256"] == result.data["input_sha256"]:
                checks["object_restart_preserved_result"] = True
                break
        except Exception:
            time.sleep(0.5)
    compose("stop", "postgres")
    try:
        try:
            client.status(job.id)
            checks["database_outage_explicit"] = False
        except urllib.error.HTTPError as exc:
            checks["database_outage_explicit"] = exc.code == 503
    finally:
        compose("start", "postgres")
    for _ in range(40):
        try:
            checks["database_restart_preserved_job"] = client.status(job.id).status == "COMPLETED"
            break
        except Exception:
            time.sleep(0.5)
    report = {
        "schema": "yaradec.phase12-fault-injection/v1",
        "checks": checks,
        "passed": len(checks) == 7 and all(checks.values()),
        "duration_seconds": time.monotonic() - started,
        "scope": "owned local Compose 0.4.0 deployment",
        "native_compile_and_scan_faults": "NOT_RUN: accepted runsc attestation unavailable",
        "result_persistence_kill_window": "covered by atomic/fencing tests, not live SIGKILL",
    }
    output = Path("build/phase12/fault-injection.json")
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
