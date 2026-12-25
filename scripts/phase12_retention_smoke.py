"""Exercise automatic retention deletion on the owned loopback deployment."""

from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

BASE = "http://127.0.0.1:8745"
COMPOSE = [
    "docker",
    "compose",
    "--env-file",
    "build/phase10/deployment.env",
    "-f",
    "deploy/compose/compose.yaml",
]


def request(path: str, token: str, data: bytes | None = None) -> tuple[int, dict[str, object]]:
    headers = {"Authorization": "Bearer " + token}
    if data is not None:
        headers["Content-Type"] = "application/octet-stream"
    item = urllib.request.Request(BASE + path, data=data, headers=headers)
    try:
        with urllib.request.urlopen(item, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def main() -> None:
    token = Path("build/phase10/api-token").read_text().strip()
    data = Path("tests/fixtures/production_namespaced.yarc").read_bytes()
    status, uploaded = request("/v1/artifacts", token, data)
    if status != 201:
        raise RuntimeError("controlled upload failed")
    ident = str(uploaded["id"])
    uuid.UUID(ident)
    started = time.monotonic()
    subprocess.run(
        COMPOSE
        + [
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "yaradec",
            "-d",
            "yaradec",
            "-c",
            f"UPDATE artifacts SET retention_until=now()-interval '1 second' WHERE id='{ident}'",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(COMPOSE + ["restart", "worker"], check=True, capture_output=True)
    deleted = False
    for _ in range(40):
        if request("/v1/artifacts/" + ident, token)[0] == 404:
            deleted = True
            break
        time.sleep(0.5)
    event = subprocess.run(
        COMPOSE
        + [
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "yaradec",
            "-d",
            "yaradec",
            "-Atc",
            "SELECT count(*) FROM audit_events "
            f"WHERE subject='{ident}' AND event='retention_deleted'",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    report = {
        "schema": "yaradec.phase12-retention-smoke/v1",
        "checks": {
            "expired_artifact_deleted": deleted,
            "content_free_retention_audit_event": event == "1",
        },
        "duration_seconds": time.monotonic() - started,
        "passed": deleted and event == "1",
        "scope": "owned loopback Compose deployment; controlled fixture",
    }
    output = Path("build/phase12/retention-smoke.json")
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
