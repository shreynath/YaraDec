"""Bounded fault injection restricted to the owned yaradec-phase10 Compose stack."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
import urllib.error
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


def compose(*args: str) -> None:
    subprocess.run(CMD + list(args), check=True, capture_output=True, timeout=40)


def main() -> None:
    c = YaraDecClient("http://127.0.0.1:8745", Path("build/phase10/api-token").read_text().strip())
    paths = [
        p
        for p in Path("build/phase9/holdout/frozen-phase8-first-pass").glob("*/compiled/*.yarc")
        if hashlib.sha256(p.read_bytes()).hexdigest()
        == "9e37281c0ef646c4e64f5a25fc1eb68fa00d6bf6df8f1528a960e6ba3d1f5bbc"
    ]
    if not paths:
        raise RuntimeError("known slow authorized laboratory artifact unavailable")
    checks = {}
    started = time.monotonic()
    job = c.submit(paths[0])
    deadline = time.monotonic() + 20
    while c.status(job.id).status != "RUNNING":
        if time.monotonic() > deadline:
            raise TimeoutError("job not claimed")
        time.sleep(0.1)
    compose("kill", "-s", "SIGKILL", "worker")
    # Compose kill suppresses automatic restart; explicitly restart the crashed consumer.
    compose("start", "worker")
    result = c.wait(job.id, timeout=100, poll_seconds=1)
    checks["worker_killed_during_recovery"] = (
        result.data["recoveries"][0]["status"] == "RECONSTRUCTED"
    )
    raw = c._request("GET", "/v1/analyses/" + job.id)
    checks["crashed_lease_retried"] = raw["attempts"] >= 2
    compose("stop", "objects")
    try:
        try:
            c._request("GET", "/health/ready")
            checks["object_outage_not_ready"] = False
        except urllib.error.HTTPError as exc:
            checks["object_outage_not_ready"] = exc.code == 503
    finally:
        compose("start", "objects")
    for _ in range(40):
        try:
            c._request("GET", "/health/ready")
            break
        except Exception:
            time.sleep(1)
    checks["objects_persist_after_restart"] = (
        c.result(job.id).data["input_sha256"] == result.data["input_sha256"]
    )
    compose("stop", "postgres")
    try:
        try:
            c.status(job.id)
            checks["database_outage_explicit"] = False
        except urllib.error.HTTPError as exc:
            checks["database_outage_explicit"] = exc.code == 503
    finally:
        compose("start", "postgres")
    for _ in range(30):
        try:
            c.status(job.id)
            break
        except Exception:
            time.sleep(1)
    checks["database_persists_after_restart"] = c.status(job.id).status == "COMPLETED"
    report = {
        "checks": checks,
        "passed": all(checks.values()),
        "duration_seconds": time.monotonic() - started,
        "scope": "owned local Compose services; no external infrastructure",
    }
    Path("build/phase10/fault-injection.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
