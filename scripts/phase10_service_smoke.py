"""Real HTTP/SDK integration and controlled restart/worker-kill checks on local Compose."""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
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


def main() -> None:
    token = Path("build/phase10/api-token").read_text().strip()
    client = YaraDecClient("http://127.0.0.1:8745", token)
    checks = {}
    started = time.monotonic()
    job = client.submit("tests/fixtures/production_namespaced.yarc")
    result = client.wait(job.id, timeout=90, poll_seconds=1)
    checks["sdk_end_to_end"] = result.data["recoveries"][0]["status"] == "RECONSTRUCTED"
    checks["namespace_bundle"] = set(result.source_bundles[0]["sources"]) == {"alpha", "beta"}
    checks["verification_evidence"] = bool(client.verification(job.id)["artifacts"])
    checks["source_endpoint"] = bool(client.source(job.id)["artifacts"])
    subprocess.run(COMPOSE + ["restart", "api"], check=True, capture_output=True)
    for _ in range(30):
        try:
            if client.status(job.id).status == "COMPLETED":
                break
        except Exception:
            time.sleep(1)
    checks["api_restart_persistence"] = (
        client.result(job.id).data["input_sha256"] == result.data["input_sha256"]
    )
    subprocess.run(COMPOSE + ["stop", "worker"], check=True, capture_output=True)
    cancelled = client.submit("tests/fixtures/production_namespaced.yarc")
    checks["queued_cancellation"] = client.cancel(cancelled.id)["status"] == "CANCELLED"
    pending = client.submit("tests/fixtures/production_namespaced.yarc")
    subprocess.run(COMPOSE + ["start", "worker"], check=True, capture_output=True)
    checks["queue_survives_worker_stop"] = (
        client.wait(pending.id, timeout=90, poll_seconds=1).data["status"]
        == "SUPPORTED_COMPILED_YARA"
    )
    # Claim crash: stop worker, enqueue, assign a lease as if the process died, then
    # let a real worker reclaim it after expiry. SQL failure/fencing tested separately.
    subprocess.run(COMPOSE + ["stop", "worker"], check=True, capture_output=True)
    retry = client.submit("tests/fixtures/production_namespaced.yarc")
    sql = (
        "UPDATE jobs SET status='RUNNING',lease_owner='killed-worker',"
        "lease_until=now()+interval '2 seconds',attempts=1 "
        f"WHERE id='{retry.id}';"
    )
    subprocess.run(
        COMPOSE + ["exec", "-T", "postgres", "psql", "-U", "yaradec", "-d", "yaradec", "-c", sql],
        check=True,
        capture_output=True,
    )
    subprocess.run(COMPOSE + ["start", "worker"], check=True, capture_output=True)
    recovered = client.wait(retry.id, timeout=90, poll_seconds=1)
    request = urllib.request.Request(
        "http://127.0.0.1:8745/v1/analyses/" + retry.id,
        headers={"Authorization": "Bearer " + token},
    )
    with urllib.request.urlopen(request) as response:
        status = json.load(response)
    checks["expired_lease_reclaimed"] = (
        status["attempts"] == 2 and recovered.data["status"] == "SUPPORTED_COMPILED_YARA"
    )
    report = {
        "checks": checks,
        "passed": all(checks.values()),
        "elapsed_seconds": time.monotonic() - started,
        "deployment": "Docker Compose / loopback API / PostgreSQL / SeaweedFS S3 / recovery worker",
        "native_verification": "disabled; no native isolation claim",
        "fault_scope": "owned yaradec-phase10 Compose project only",
    }
    Path("build/phase10/service-smoke.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
