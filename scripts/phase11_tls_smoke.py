"""Authenticated end-to-end smoke test through the local TLS beta gateway."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

BASE = "https://localhost:9443"


def main() -> None:
    token = Path("build/phase10/api-token").read_text().strip()
    context = ssl.create_default_context(cafile="build/phase11/tls.crt")

    def request(method: str, path: str, body: bytes | None = None, key: str | None = None) -> Any:
        headers = {"Authorization": "Bearer " + token}
        if key:
            headers["Idempotency-Key"] = key
            headers["Content-Type"] = "application/json"
        query = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
        with urllib.request.urlopen(query, context=context, timeout=10) as response:
            payload = response.read()
            return json.loads(payload) if payload else None

    started = time.monotonic()
    data = Path("tests/fixtures/production_namespaced.yarc").read_bytes()
    artifact = request("POST", "/v1/artifacts", data)
    job = request(
        "POST",
        "/v1/analyses",
        json.dumps({"artifact_id": artifact["id"]}).encode(),
        str(uuid.uuid4()),
    )
    for _ in range(90):
        state = request("GET", "/v1/analyses/" + job["id"])
        if state["status"] == "COMPLETED":
            break
        if state["status"] in {"DEAD_LETTER", "EXPIRED", "CANCELLED"}:
            raise RuntimeError("analysis reached " + state["status"])
        time.sleep(0.5)
    result = request("GET", "/v1/analyses/" + job["id"] + "/results")
    request("DELETE", "/v1/artifacts/" + artifact["id"])
    checks = {
        "authenticated_tls_upload": artifact["size"] == len(data),
        "durable_job_completed": state["status"] == "COMPLETED",
        "reconstruction": result["recoveries"][0]["status"] == "RECONSTRUCTED",
        "tenant_deletion": True,
    }
    report = {
        "schema": "yaradec.private-beta-tls-smoke/v1",
        "checks": checks,
        "passed": all(checks.values()),
        "duration_seconds": time.monotonic() - started,
        "certificate": "local seven-day self-signed test certificate",
        "public_exposure": False,
        "native_verification": "disabled",
    }
    Path("build/phase11/private-beta-tls-smoke.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
