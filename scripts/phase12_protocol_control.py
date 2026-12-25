"""Validate the Phase 12 exact scanner protocol under non-security runc control."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

IMAGE = "yaradec-native-sandbox:4.5.8-phase12"
COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"


def main() -> None:
    directories = sorted(Path("build/phase11").glob("protocol.*"))
    if not directories:
        raise RuntimeError("frozen trusted protocol input is unavailable")
    source = directories[0].resolve()
    started = time.monotonic()
    completed = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--runtime",
            "runc",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "32",
            "--memory",
            "1024m",
            "--memory-swap",
            "1024m",
            "--cpus",
            "1",
            "--user",
            "10001:10001",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,noexec,size=40m,mode=700,uid=10001,gid=10001",
            "--mount",
            f"type=bind,src={source},dst=/input,readonly",
            IMAGE,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    result = json.loads(completed.stdout)
    engine = result.get("engine", {})
    comparison = result.get("comparison", {})
    checks = {
        "exact_yara_version": engine.get("version") == "4.5.8",
        "exact_yara_commit": engine.get("commit") == COMMIT,
        "arena_version_21": engine.get("arena_file_version") == 21,
        "all_samples_agreed": comparison.get("samples") == comparison.get("agreed"),
        "zero_scan_errors": comparison.get("scan_errors") == 0,
    }
    report = {
        "schema": "yaradec.phase12-trusted-protocol-control/v1",
        "runtime": "runc",
        "image": IMAGE,
        "checks": checks,
        "passed": all(checks.values()),
        "duration_seconds": time.monotonic() - started,
        "security_claim": "none; trusted protocol control is not runsc isolation evidence",
        "result": result,
    }
    output = Path("build/phase12/trusted-runc-protocol.json")
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
