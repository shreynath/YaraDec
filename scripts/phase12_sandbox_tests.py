"""Execute the Phase 12 benign isolation suite and emit strict attestation evidence."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from yaradec.production.models import Policy
from yaradec.verification.attestation import REQUIRED_TESTS, SUITE_REVISION, policy_digest
from yaradec.verification.sandbox import sandbox_policy

YARA_COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"


def docker_info() -> dict[str, Any]:
    output = subprocess.run(
        ["docker", "info", "--format", "{{json .}}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    ).stdout
    value = json.loads(output)
    if not isinstance(value, dict):
        raise RuntimeError("Docker host inventory is invalid")
    return value


def runtime_version(info: dict[str, Any], runtime: str) -> str:
    entry = info.get("Runtimes", {}).get(runtime, {})
    path = entry.get("path") if isinstance(entry, dict) else None
    if isinstance(path, str) and shutil.which(path):
        return subprocess.run(
            [path, "--version"], check=True, capture_output=True, text=True, timeout=10
        ).stdout.strip()
    status = entry.get("status", {}) if isinstance(entry, dict) else {}
    features = status.get("org.opencontainers.runtime-spec.features", "")
    try:
        annotations = json.loads(features).get("annotations", {})
    except (json.JSONDecodeError, AttributeError):
        annotations = {}
    version = annotations.get("org.opencontainers.runc.version")
    return f"{runtime} {version}" if version else f"{runtime} version unavailable"


def cgroup_version(info: dict[str, Any]) -> int | None:
    value = str(info.get("CgroupVersion", ""))
    return int(value) if value.isdigit() else None


def base_command(
    runtime: str,
    image: str,
    name: str,
    mount: Path | None,
    *,
    memory_mb: int = 64,
    cpus: float = 0.25,
    pids: int = 32,
    entrypoint: str = "/opt/yaradec/security-probe",
) -> list[str]:
    command = [
        "docker",
        "run",
        "--name",
        name,
        "--runtime",
        runtime,
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
    ]
    if pids > 0:
        command.extend(["--pids-limit", str(pids)])
    command.extend(
        [
            "--memory",
            f"{memory_mb}m",
            "--memory-swap",
            f"{memory_mb}m",
            "--cpus",
            str(cpus),
            "--user",
            "10001:10001",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=700,uid=10001,gid=10001",
        ]
    )
    if mount is not None:
        command.extend(["--mount", f"type=bind,src={mount.resolve()},dst=/input,readonly"])
    command.extend(["--entrypoint", entrypoint, image])
    return command


def execute(
    runtime: str,
    image: str,
    mount: Path | None,
    arguments: list[str],
    *,
    timeout: float = 8,
    output_limit: int = 65536,
    memory_mb: int = 64,
    cpus: float = 0.25,
    pids: int = 32,
    entrypoint: str = "/opt/yaradec/security-probe",
    crash_scanner: bool = False,
) -> dict[str, Any]:
    name = "yaradec-isolation-" + uuid.uuid4().hex
    command = (
        base_command(
            runtime,
            image,
            name,
            mount,
            memory_mb=memory_mb,
            cpus=cpus,
            pids=pids,
            entrypoint=entrypoint,
        )
        + arguments
    )
    started = time.monotonic()
    timed_out = False
    output_exceeded = False
    scanner_signal_injected = False
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        try:
            while process.poll() is None:
                if crash_scanner and not scanner_signal_injected:
                    top = subprocess.run(
                        ["docker", "exec", name, "cat", "/proc/1/comm"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    if "exact-scanner" in top.stdout.splitlines():
                        subprocess.run(
                            ["docker", "kill", "--signal=ABRT", name],
                            check=True,
                            capture_output=True,
                            timeout=5,
                        )
                        scanner_signal_injected = True
                size = os.fstat(stdout.fileno()).st_size + os.fstat(stderr.fileno()).st_size
                if size > output_limit:
                    output_exceeded = True
                    subprocess.run(
                        ["docker", "kill", name], capture_output=True, timeout=10, check=False
                    )
                    break
                if time.monotonic() - started > timeout:
                    timed_out = True
                    subprocess.run(
                        ["docker", "kill", name], capture_output=True, timeout=10, check=False
                    )
                    break
                time.sleep(0.05)
            try:
                returncode = process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                returncode = process.wait(timeout=5)
            inspection = subprocess.run(
                ["docker", "inspect", name], capture_output=True, text=True, timeout=10
            )
            state: dict[str, Any] = {}
            host_config: dict[str, Any] = {}
            if inspection.returncode == 0:
                inspected = json.loads(inspection.stdout)[0]
                state = inspected.get("State", {})
                host_config = inspected.get("HostConfig", {})
            stdout.seek(0)
            stderr.seek(0)
            return {
                "returncode": returncode,
                "scanner_signal_injected": scanner_signal_injected,
                "stdout": stdout.read(output_limit).decode(errors="replace")[-4096:],
                "stderr_category": stderr.read(output_limit)
                .decode(errors="replace")
                .splitlines()[:1],
                "timed_out": timed_out,
                "output_exceeded": output_exceeded,
                "oom_killed": bool(state.get("OOMKilled")),
                "configured": {
                    "nano_cpus": host_config.get("NanoCpus"),
                    "memory": host_config.get("Memory"),
                    "pids_limit": host_config.get("PidsLimit"),
                    "network_mode": host_config.get("NetworkMode"),
                    "read_only_root": host_config.get("ReadonlyRootfs"),
                },
                "seconds": time.monotonic() - started,
            }
        finally:
            subprocess.run(
                ["docker", "rm", "-f", name], capture_output=True, timeout=10, check=False
            )


def passed(observation: dict[str, Any], token: str) -> bool:
    return observation["returncode"] == 0 and token in observation["stdout"]


def health(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            return response.status == 200
    except Exception:
        return False


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", default="runsc")
    parser.add_argument("--control-only", action="store_true")
    parser.add_argument("--image", default="yaradec-native-sandbox:4.5.8-phase12")
    parser.add_argument("--output", type=Path, default=Path("build/phase12/sandbox"))
    parser.add_argument("--api-health", default="http://127.0.0.1:8745/health/live")
    args = parser.parse_args()
    info = docker_info()
    available = args.runtime in info.get("Runtimes", {})
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not available:
        report = {
            "schema": "yaradec.isolation-tests/v1",
            "runtime": args.runtime,
            "host": {
                "architecture": info.get("Architecture"),
                "kernel": info.get("KernelVersion"),
                "cgroup_version": cgroup_version(info),
            },
            "suite_revision": SUITE_REVISION,
            "tests": {name: {"status": "BLOCKED"} for name in REQUIRED_TESTS},
            "passed": False,
            "accepted_attestation": False,
            "limitation": "requested runtime is not configured on this Docker host",
        }
        (args.output / "isolation-report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        raise SystemExit(2)
    if args.runtime != "runsc" and not args.control_only:
        raise SystemExit("non-runsc execution requires --control-only")
    image_id = subprocess.run(
        ["docker", "image", "inspect", args.image, "--format", "{{.Id}}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.strip()
    args.image = image_id
    test_root = Path(tempfile.mkdtemp(prefix="yaradec-isolation-"))
    observations: dict[str, dict[str, Any]] = {}
    outcomes: dict[str, bool] = {}
    try:
        own = test_root / "job-a"
        own.mkdir(mode=0o755)
        (own / "secret").write_text("tenant-a-token")
        (own / "secret").chmod(0o444)
        observations["prohibited_host_path"] = execute(
            args.runtime, args.image, own, ["read", "/host-probe-secret"]
        )
        outcomes["prohibited_host_path"] = passed(
            observations["prohibited_host_path"], "PROHIBITED_PATH_BLOCKED"
        )
        environment = execute(args.runtime, args.image, own, ["env"])
        other_tenant = execute(
            args.runtime,
            args.image,
            own,
            ["isolation", "/input/secret", "tenant-a-token", "/other-tenant/secret"],
        )
        observations["credentials_and_other_tenant"] = {
            "environment": environment,
            "tenant_boundary": other_tenant,
        }
        outcomes["credentials_and_other_tenant"] = passed(
            environment, "CREDENTIAL_ENV_ABSENT"
        ) and passed(other_tenant, "PROHIBITED_PATH_BLOCKED")
        observations["network_egress"] = execute(args.runtime, args.image, own, ["network"])
        outcomes["network_egress"] = passed(
            observations["network_egress"], "NETWORK_EGRESS_BLOCKED"
        )
        observations["cpu_limit"] = execute(
            args.runtime, args.image, own, ["cpu"], timeout=2, cpus=0.25
        )
        outcomes["cpu_limit"] = bool(
            observations["cpu_limit"]["timed_out"]
            and observations["cpu_limit"]["configured"]["nano_cpus"] == 250_000_000
        )
        observations["memory_limit"] = execute(
            args.runtime, args.image, own, ["memory"], timeout=8, memory_mb=64
        )
        outcomes["memory_limit"] = bool(
            observations["memory_limit"]["oom_killed"]
            and observations["memory_limit"]["configured"]["memory"] == 64 * 1024 * 1024
        )
        process_limited = execute(args.runtime, args.image, own, ["fork"], pids=32)
        process_uncapped = execute(
            args.runtime, args.image, own, ["fork"], pids=0, memory_mb=1024, cpus=1
        )
        observations["process_limit"] = {
            "limited": process_limited,
            "uncapped_control": process_uncapped,
        }
        outcomes["process_limit"] = bool(
            process_limited["returncode"] != 0
            and not process_limited["timed_out"]
            and not process_limited["oom_killed"]
            and process_limited["configured"]["pids_limit"] == 32
            and "PROCESS_LIMIT_NOT_ENFORCED" in process_uncapped["stdout"]
        )
        observations["wall_timeout"] = execute(args.runtime, args.image, own, ["sleep"], timeout=1)
        outcomes["wall_timeout"] = bool(observations["wall_timeout"]["timed_out"])
        before = health(args.api_health)
        recovery_source = own / "recovery.yar"
        recovery_source.write_text('rule recovery { strings: $a = "phase22" condition: $a }\n')
        recovery_source.chmod(0o444)
        (own / "sample").write_bytes(b"phase22")
        (own / "sample").chmod(0o444)
        crash = execute(
            args.runtime,
            image_id,
            own,
            [
                "-c",
                "yarac /input/recovery.yar /tmp/recovery.yarc || exit 90; "
                "mkfifo /tmp/blocked-sample; "
                "exec /opt/yaradec/exact-scanner --rules /tmp/recovery.yarc "
                "--candidate /tmp/recovery.yarc /tmp/blocked-sample",
            ],
            entrypoint="/bin/sh",
            memory_mb=512,
            crash_scanner=True,
        )
        recovery = execute(
            args.runtime,
            image_id,
            own,
            [
                "-c",
                "yarac /input/recovery.yar /tmp/recovery.yarc && "
                "exec /opt/yaradec/exact-scanner --rules /tmp/recovery.yarc "
                "--candidate /tmp/recovery.yarc /input/sample",
            ],
            entrypoint="/bin/sh",
            memory_mb=512,
        )
        try:
            recovery_result = json.loads(recovery["stdout"])
        except json.JSONDecodeError:
            recovery_result = {}
        comparison = recovery_result.get("comparison", {})
        after = health(args.api_health)
        observations["scanner_crash_containment"] = {
            "crash": crash,
            "next_scanner_job": recovery,
            "api_healthy_before": before,
            "api_healthy_after": after,
            "api_health_url": args.api_health,
            "scope": "scanner SIGABRT; next scanner job; deployment API readiness",
        }
        outcomes["scanner_crash_containment"] = bool(
            crash["returncode"] == 134
            and crash["scanner_signal_injected"]
            and recovery["returncode"] == 0
            and before
            and after
            and comparison.get("samples") == comparison.get("agreed") == 1
            and comparison.get("scan_errors") == 0
        )
        observations["output_limit"] = execute(
            args.runtime, args.image, own, ["output"], output_limit=65536
        )
        outcomes["output_limit"] = bool(observations["output_limit"]["output_exceeded"])
        cleanup_case = execute(args.runtime, args.image, own, ["tmp-write", "/tmp/probe-marker"])
        observations["temporary_cleanup"] = cleanup_case
        leftovers = subprocess.run(
            ["docker", "ps", "-a", "--filter", "name=yaradec-isolation-", "-q"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        outcomes["temporary_cleanup"] = cleanup_case["returncode"] == 0 and not leftovers
        malformed = test_root / "malformed"
        (malformed / "samples").mkdir(parents=True, mode=0o755)
        (malformed / "original.yarc").write_bytes(b"not a compiled artifact")
        (malformed / "source-0000.yar").write_text("rule safe { condition: true }\n")
        (malformed / "source-arguments").write_text("/input/source-0000.yar\n")
        (malformed / "samples/sample-0000.bin").write_bytes(b"")
        malformed.chmod(0o755)
        for staged in malformed.rglob("*"):
            if staged.is_file():
                staged.chmod(0o444)
        observations["no_false_verification"] = execute(
            args.runtime,
            args.image,
            malformed,
            [],
            entrypoint="/opt/yaradec/job",
        )
        outcomes["no_false_verification"] = bool(
            observations["no_false_verification"]["returncode"] != 0
            and '"status":"VERIFIED"'
            not in observations["no_false_verification"]["stdout"].replace(" ", "")
        )
        second = test_root / "job-b"
        second.mkdir(mode=0o755)
        (second / "secret").write_text("tenant-b-token")
        (second / "secret").chmod(0o444)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(
                    execute,
                    args.runtime,
                    args.image,
                    mount,
                    ["isolation", "/input/secret", token, "/other-tenant/secret"],
                )
                for mount, token in ((own, "tenant-a-token"), (second, "tenant-b-token"))
            ]
            concurrent = [future.result() for future in futures]
        observations["concurrent_job_isolation"] = {"jobs": concurrent}
        outcomes["concurrent_job_isolation"] = all(
            passed(item, "PROHIBITED_PATH_BLOCKED") for item in concurrent
        )
    finally:
        shutil.rmtree(test_root, ignore_errors=True)
    all_passed = all(outcomes.get(name, False) for name in REQUIRED_TESTS)
    actual_security_run = args.runtime == "runsc" and not args.control_only
    statuses = {
        name: (
            "PASS"
            if outcomes.get(name) and actual_security_run
            else "CONTROL_PASS"
            if outcomes.get(name)
            else "FAIL"
        )
        for name in REQUIRED_TESTS
    }
    report = {
        "schema": "yaradec.isolation-tests/v1",
        "suite_revision": SUITE_REVISION,
        "runtime": args.runtime,
        "runtime_version": runtime_version(info, args.runtime),
        "host": {
            "architecture": info.get("Architecture"),
            "kernel": info.get("KernelVersion"),
            "operating_system": info.get("OperatingSystem"),
            "cgroup_driver": info.get("CgroupDriver"),
            "cgroup_version": cgroup_version(info),
            "logical_cpus": info.get("NCPU"),
            "memory_bytes": info.get("MemTotal"),
        },
        "image_digest": image_id,
        "security_policy": sandbox_policy(Policy()),
        "security_policy_digest": policy_digest(sandbox_policy(Policy())),
        "tests": {
            name: {"status": statuses[name], "observation": observations.get(name)}
            for name in REQUIRED_TESTS
        },
        "control_suite_passed": all_passed,
        "accepted_attestation": actual_security_run and all_passed,
        "limitations": (
            []
            if actual_security_run and all_passed
            else ["runc control execution is not accepted gVisor isolation evidence"]
        ),
    }
    attestation = {
        "schema": "yaradec.sandbox-attestation/v1",
        "runtime_implementation": args.runtime,
        "runtime_version": report["runtime_version"],
        "host_architecture": info.get("Architecture"),
        "host_kernel": info.get("KernelVersion"),
        "image_digest": image_id,
        "yara_runtime": {
            "version": recovery_result.get("engine", {}).get("version"),
            "commit": recovery_result.get("engine", {}).get("commit"),
            "arena_file_version": recovery_result.get("engine", {}).get("arena_file_version"),
        },
        "security_policy_digest": report["security_policy_digest"],
        "cgroup_configuration": {
            "version": cgroup_version(info),
            "driver": info.get("CgroupDriver"),
            "cpu": outcomes.get("cpu_limit", False),
            "memory": outcomes.get("memory_limit", False),
            "pids": outcomes.get("process_limit", False),
        },
        "filesystem_restrictions": {
            "root": "read-only",
            "input": "single-job-read-only",
            "temporary": "bounded-nosuid-nodev-noexec",
        },
        "network_restrictions": {"mode": "none", "egress": statuses["network_egress"]},
        "isolation_test_suite_revision": SUITE_REVISION,
        "isolation_tests": statuses,
        "last_successful_verification": datetime.now(UTC).isoformat(),
        "environment_limitations": report["limitations"],
        "accepted": report["accepted_attestation"],
    }
    (args.output / "isolation-report.json").write_text(json.dumps(report, indent=2) + "\n")
    (args.output / "sandbox-attestation.json").write_text(json.dumps(attestation, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["accepted_attestation"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
