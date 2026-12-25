"""Cold deployed queue workload using SHA-256-distinct controlled artifacts."""

from __future__ import annotations

import hashlib
import json
import ssl
import subprocess
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

BASE = "https://localhost:9443"
COMPOSE = [
    "docker", "compose", "--env-file", "build/phase10/deployment.env",
    "-f", "deploy/compose/compose.yaml", "-f", "deploy/private-beta/compose.override.yaml",
]


def quantiles(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    return {
        str(value): ordered[min(len(ordered) - 1, int(value * len(ordered)))]
        for value in (0.5, 0.95, 0.99)
    }


def sql(statement: str) -> None:
    subprocess.run(
        COMPOSE
        + ["exec", "-T", "postgres", "psql", "-U", "yaradec", "-d", "yaradec", "-c", statement],
        check=True,
        capture_output=True,
        timeout=15,
    )


def main() -> None:
    paths = sorted(Path("build/phase11/cold-corpus").glob("artifact-*.bin"))[:1000]
    if len(paths) != 1000:
        raise SystemExit("generate the 10,000-artifact cold corpus first")
    hashes = {hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}
    if len(hashes) != len(paths):
        raise RuntimeError("API workload is not unique")
    token = Path("build/phase10/api-token").read_text().strip()
    context = ssl.create_default_context(cafile="build/phase11/tls.crt")

    def request(method: str, path: str, body: bytes | None = None, key: str | None = None) -> Any:
        headers = {"Authorization": "Bearer " + token}
        if key:
            headers["Idempotency-Key"] = key
            headers["Content-Type"] = "application/json"
        query = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
        with urllib.request.urlopen(query, context=context, timeout=15) as response:
            payload = response.read()
            return json.loads(payload) if payload else None

    sql("UPDATE tenants SET max_requests=1000000,max_pending=2000 WHERE id='local'")
    report: dict[str, Any] = {
        "schema": "yaradec.cold-unique-api-load/v1",
        "unique_sha256": len(hashes),
        "worker_replicas": 2,
        "native_verification": False,
    }
    artifacts: list[dict[str, Any]] = []
    try:
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=8) as pool:
            artifacts = list(
                pool.map(lambda path: request("POST", "/v1/artifacts", path.read_bytes()), paths)
            )
        upload_elapsed = time.monotonic() - started
        report["upload"] = {
            "inputs": len(paths),
            "bytes": sum(path.stat().st_size for path in paths),
            "seconds": upload_elapsed,
            "inputs_per_second": len(paths) / upload_elapsed,
        }
        jobs = []
        submit_latencies = []
        stage_started = time.monotonic()
        for offset in range(0, len(artifacts), 50):
            started = time.monotonic()
            payload = json.dumps(
                {"artifacts": [item["id"] for item in artifacts[offset : offset + 50]]}
            ).encode()
            response = request("POST", "/v1/batches", payload, str(uuid.uuid4()))
            submit_latencies.append(time.monotonic() - started)
            jobs.extend(item["job"]["id"] for item in response["items"])
        submitted_at = time.monotonic()
        pending = set(jobs)
        completions = []
        failures = []
        while pending and time.monotonic() - stage_started < 600:
            for offset in range(0, 10000, 100):
                rows = request("GET", f"/v1/analyses?limit=100&offset={offset}")["items"]
                if not rows:
                    break
                for row in rows:
                    if row["id"] not in pending:
                        continue
                    if row["status"] == "COMPLETED":
                        pending.remove(row["id"])
                        completions.append(time.monotonic() - stage_started)
                    elif row["status"] in {"DEAD_LETTER", "EXPIRED", "CANCELLED"}:
                        pending.remove(row["id"])
                        failures.append(row["status"])
            if pending:
                time.sleep(0.25)
        if pending:
            raise TimeoutError(f"{len(pending)} jobs did not reach a terminal state")
        samples = [
            request("GET", f"/v1/analyses/{jobs[index]}/results")
            for index in range(0, 1000, 100)
        ]
        elapsed = time.monotonic() - stage_started
        report["analysis"] = {
            "jobs": len(jobs),
            "seconds": elapsed,
            "jobs_per_second": len(jobs) / elapsed,
            "batch_submission_latency_seconds": quantiles(submit_latencies),
            "queue_and_service_from_submission_end_seconds": quantiles(
                [max(0.0, value - (submitted_at - stage_started)) for value in completions]
            ),
            "total_completion_from_stage_start_seconds": quantiles(completions),
            "failures": failures,
            "sampled_reconstructed_results": sum(
                item["recoveries"][0]["status"] == "RECONSTRUCTED" for item in samples
            ),
        }
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(
                pool.map(
                    lambda item: request("DELETE", "/v1/artifacts/" + item["id"]), artifacts
                )
            )
        report["cleanup"] = {"artifacts_deleted": len(artifacts)}
    finally:
        sql(
            "UPDATE tenants SET max_requests=120,max_pending=100,rate_count=0,"
            "rate_window=now() WHERE id='local'"
        )
    report["limitations"] = [
        "Controlled 4.5.4 outputs are unique but are not independently acquired.",
        (
            "Queue-and-service latency still combines lease polling, process startup, "
            "recovery, and persistence."
        ),
        "Native verification is disabled because runsc is unavailable on this host.",
    ]
    Path("build/phase11/cold-unique-api-load.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
