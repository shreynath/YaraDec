"""Inventory a candidate dedicated Linux host without changing it."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any


def docker_inventory() -> tuple[dict[str, Any] | None, str | None]:
    try:
        output = subprocess.run(
            ["docker", "info", "--format", "{{json .}}"],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        ).stdout
        value = json.loads(output)
        return (value if isinstance(value, dict) else None), None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return None, type(exc).__name__


def main() -> None:
    output = Path("build/phase12/linux-preflight.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    system = platform.system()
    architecture = platform.machine()
    kernel = platform.release()
    cgroup = Path("/sys/fs/cgroup/cgroup.controllers")
    docker, docker_error = docker_inventory()
    runtimes = sorted((docker or {}).get("Runtimes", {}))
    memory = None
    if hasattr(os, "sysconf"):
        try:
            memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        except (ValueError, OSError):
            pass
    work = Path(os.environ.get("YARADEC_SANDBOX_WORK_ROOT", "/var/lib/yaradec-native"))
    parent = next((item for item in (work, *work.parents) if item.exists()), Path("/"))
    filesystem = os.statvfs(parent)
    checks = {
        "linux_host": system == "Linux",
        "supported_architecture": architecture in {"x86_64", "aarch64", "arm64"},
        "cgroup_v2": cgroup.is_file(),
        "docker_accessible": docker is not None,
        "runsc_configured": "runsc" in runtimes,
        "work_root_not_home": not str(work).startswith(str(Path.home())),
    }
    report = {
        "schema": "yaradec.linux-native-preflight/v1",
        "host": {
            "system": system,
            "architecture": architecture,
            "kernel": kernel,
            "logical_cpus": os.cpu_count(),
            "memory_bytes": memory,
        },
        "container_runtime": {
            "docker_error": docker_error,
            "operating_system": (docker or {}).get("OperatingSystem"),
            "architecture": (docker or {}).get("Architecture"),
            "kernel": (docker or {}).get("KernelVersion"),
            "cgroup_driver": (docker or {}).get("CgroupDriver"),
            "cgroup_version": (docker or {}).get("CgroupVersion"),
            "runtimes": runtimes,
            "default_runtime": (docker or {}).get("DefaultRuntime"),
        },
        "filesystem": {
            "work_root": str(work),
            "existing_parent": str(parent),
            "free_bytes": filesystem.f_bavail * filesystem.f_frsize,
            "block_size": filesystem.f_frsize,
        },
        "runtime_permissions": {
            "docker_cli": shutil.which("docker"),
            "docker_accessible": docker is not None,
            "coordinator_requires_high_trust_docker_control": True,
        },
        "checks": checks,
        "compatible": all(checks.values()),
        "limitation": (
            None
            if all(checks.values())
            else (
                "live native isolation remains disabled until every preflight "
                "and isolation test passes"
            )
        ),
    }
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["compatible"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
