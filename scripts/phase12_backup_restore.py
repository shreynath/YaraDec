"""Exercise schema-3 database and object restore in disposable local resources."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
import uuid
from pathlib import Path

COMPOSE = [
    "docker",
    "compose",
    "--env-file",
    "build/phase10/deployment.env",
    "-f",
    "deploy/compose/compose.yaml",
]


def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(command, check=True, **kwargs)  # type: ignore[arg-type]


def main() -> None:
    output = Path("build/phase12/backup")
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    output.chmod(0o700)
    database = output / "database.sql"
    objects = output / "objects.tar"
    started = time.monotonic()
    dump = run(
        COMPOSE + ["exec", "-T", "postgres", "pg_dump", "-U", "yaradec", "yaradec"],
        capture_output=True,
    ).stdout
    database.write_bytes(dump)
    database.chmod(0o600)
    run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--volume",
            "yaradec-phase10_objects:/source:ro",
            "--volume",
            f"{output.resolve()}:/backup",
            "alpine:3.21",
            "tar",
            "-cf",
            "/backup/objects.tar",
            "-C",
            "/source",
            ".",
        ],
        capture_output=True,
    )
    objects.chmod(0o600)
    suffix = uuid.uuid4().hex[:12]
    container = "yaradec-phase12-restore-" + suffix
    volume = "yaradec-phase12-restore-objects-" + suffix
    checks: dict[str, bool] = {}
    try:
        run(["docker", "volume", "create", volume], capture_output=True)
        run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--volume",
                f"{volume}:/restore",
                "--volume",
                f"{output.resolve()}:/backup:ro",
                "alpine:3.21",
                "tar",
                "-xf",
                "/backup/objects.tar",
                "-C",
                "/restore",
            ],
            capture_output=True,
        )
        listing = run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--volume",
                f"{volume}:/restore:ro",
                "alpine:3.21",
                "find",
                "/restore",
                "-type",
                "f",
            ],
            capture_output=True,
        ).stdout.splitlines()
        checks["object_restore_has_files"] = bool(listing)
        run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container,
                "--env-file",
                "build/phase10/deployment.env",
                "--env",
                "POSTGRES_DB=yaradec",
                "--env",
                "POSTGRES_USER=yaradec",
                "postgres:17.5-bookworm",
            ],
            capture_output=True,
        )
        for _ in range(60):
            ready = subprocess.run(
                ["docker", "exec", container, "pg_isready", "-U", "yaradec", "-d", "yaradec"],
                capture_output=True,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.5)
        restored = subprocess.run(
            ["docker", "exec", "-i", container, "psql", "-U", "yaradec", "-d", "yaradec"],
            input=dump,
            capture_output=True,
        )
        checks["database_restore_command"] = restored.returncode == 0
        query = run(
            [
                "docker",
                "exec",
                container,
                "psql",
                "-U",
                "yaradec",
                "-d",
                "yaradec",
                "-Atc",
                "SELECT count(*) FROM schema_versions WHERE version IN (1,2,3)",
            ],
            capture_output=True,
        ).stdout.strip()
        checks["database_schema_1_2_3_restored"] = query == b"3"
        retention = run(
            [
                "docker",
                "exec",
                container,
                "psql",
                "-U",
                "yaradec",
                "-d",
                "yaradec",
                "-Atc",
                "SELECT count(*) FROM artifacts WHERE retention_until IS NULL",
            ],
            capture_output=True,
        ).stdout.strip()
        checks["restored_artifacts_have_retention"] = retention == b"0"
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True)
    report = {
        "schema": "yaradec.phase12-backup-restore/v1",
        "checks": checks,
        "passed": bool(checks) and all(checks.values()),
        "duration_seconds": time.monotonic() - started,
        "database_sha256": hashlib.sha256(database.read_bytes()).hexdigest(),
        "objects_sha256": hashlib.sha256(objects.read_bytes()).hexdigest(),
        "scope": "owned local Compose data restored into disposable resources",
    }
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
