"""Actual local HTTP load; repeated artifact submissions never count as unique recoveries."""

from __future__ import annotations

import json
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from yaradec.sdk import YaraDecClient

CMD = [
    "docker",
    "compose",
    "--env-file",
    "build/phase10/deployment.env",
    "-f",
    "deploy/compose/compose.yaml",
]


def sql(statement: str) -> None:
    subprocess.run(
        CMD + ["exec", "-T", "postgres", "psql", "-U", "yaradec", "-d", "yaradec", "-c", statement],
        check=True,
        capture_output=True,
        timeout=15,
    )


def quantiles(values: list[float]) -> dict[str, float]:
    values.sort()
    return {str(p): values[min(len(values) - 1, int(p * len(values)))] for p in (0.5, 0.95, 0.99)}


def main() -> None:
    client = YaraDecClient(
        "http://127.0.0.1:8745", Path("build/phase10/api-token").read_text().strip()
    )
    # Explicit, temporary administrator changes for this owned local test tenant.
    sql("UPDATE tenants SET max_requests=1000000,max_pending=2000 WHERE id='local'")
    subprocess.run(
        CMD + ["up", "-d", "--scale", "worker=2", "worker"], check=True, capture_output=True
    )
    report = {
        "unique_compiled_artifacts": 1,
        "worker_replicas": 2,
        "native_verification": False,
        "stages": [],
    }
    try:
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            uploads = list(
                pool.map(
                    lambda _: client.upload("tests/fixtures/production_namespaced.yarc"), range(100)
                )
            )
        elapsed = time.monotonic() - started
        report["stages"].append(
            {
                "kind": "ingestion",
                "submissions": 100,
                "seconds": elapsed,
                "uploads_per_second": 100 / elapsed,
                "bytes": 8630 * 100,
            }
        )
        for count in (100, 1000):
            started = time.monotonic()
            jobs = []
            latencies = []
            for offset in range(0, count, 50):
                begin = time.monotonic()
                submitted = client._request(
                    "POST",
                    "/v1/batches",
                    json.dumps({"artifacts": [uploads[0]] * min(50, count - offset)}).encode(),
                    key=str(uuid.uuid4()),
                )
                latencies.append(time.monotonic() - begin)
                jobs.extend(item["job"]["id"] for item in submitted["items"])
            pending = set(jobs)
            completion = []
            deadline = time.monotonic() + 300
            while pending and time.monotonic() < deadline:
                for offset in range(0, count + 200, 100):
                    records = client._request("GET", f"/v1/analyses?limit=100&offset={offset}")[
                        "items"
                    ]
                    for row in records:
                        if row["id"] in pending and row["status"] in (
                            "COMPLETED",
                            "DEAD_LETTER",
                            "EXPIRED",
                        ):
                            if row["status"] != "COMPLETED":
                                raise RuntimeError("failed job: " + row["status"])
                            pending.remove(row["id"])
                            completion.append(time.monotonic() - started)
                if pending:
                    time.sleep(0.25)
            if pending:
                raise TimeoutError("load jobs did not finish")
            # Validate actual result retrieval after queue completion.
            checked = [client.result(jobs[i]).data for i in (0, len(jobs) // 2, len(jobs) - 1)]
            assert all(r["recoveries"][0]["status"] == "RECONSTRUCTED" for r in checked)
            elapsed = time.monotonic() - started
            report["stages"].append(
                {
                    "kind": "end-to-end-repeated-artifact",
                    "submissions": count,
                    "seconds": elapsed,
                    "jobs_per_second": count / elapsed,
                    "batch_submission_latency_seconds": quantiles(latencies),
                    "completion_from_stage_start_seconds": quantiles(completion),
                    "failures": 0,
                    "sampled_result_reports": len(checked),
                }
            )
            Path("build/phase10/api-load.json").write_text(json.dumps(report, indent=2) + "\n")

        def request_status(_: int) -> float:
            start = time.monotonic()
            client.status(jobs[0])
            return time.monotonic() - start

        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            latencies = list(pool.map(request_status, range(10000)))
        elapsed = time.monotonic() - started
        report["stages"].append(
            {
                "kind": "status-read-only",
                "requests": 10000,
                "seconds": elapsed,
                "requests_per_second": 10000 / elapsed,
                "latency_seconds": quantiles(latencies),
            }
        )
    finally:
        sql(
            "UPDATE tenants SET max_requests=120,max_pending=100,rate_count=0,"
            "rate_window=now() WHERE id='local'"
        )
    report["limitations"] = [
        "One unique laboratory artifact; repeated jobs are orchestration load only.",
        "Completion percentiles include queue waiting from stage start, not isolated service time.",
        "Two Docker workers share one development host; no multi-host efficiency claim.",
    ]
    Path("build/phase10/api-load.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
