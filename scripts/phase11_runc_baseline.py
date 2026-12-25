"""Benign container-control baseline; explicitly not gVisor evidence."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def execute(script: str, memory: str = "64m", pids: str = "16") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "docker", "run", "--rm", "--runtime", "runc", "--network", "none",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--pids-limit", pids, "--memory", memory, "--memory-swap", memory,
            "--user", "10001:10001", "--tmpfs", "/tmp:size=8m,mode=1777,noexec,nosuid,nodev",
            "alpine:3.21", "sh", "-c", script,
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )


def main() -> None:
    checks = {
        "network_egress_blocked": execute("wget -T 2 -qO- https://1.1.1.1").returncode != 0,
        "root_filesystem_read_only": execute("touch /unauthorized").returncode != 0,
        "host_home_absent": execute("test ! -e /host-home && test ! -e /root/.ssh").returncode
        == 0,
        "non_root": execute("test $(id -u) -eq 10001").returncode == 0,
        "no_new_privileges": (
            execute("grep -q 'NoNewPrivs:[[:space:]]*1' /proc/self/status").returncode == 0
        ),
    }
    report = {
        "schema": "yaradec.runc-control-baseline/v1",
        "runtime": "runc",
        "checks": checks,
        "passed": all(checks.values()),
        "security_claim": "none; Docker runc is not the required native verification boundary",
        "runsc_available": False,
    }
    output = Path("build/phase11/runc-control-baseline.json")
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
