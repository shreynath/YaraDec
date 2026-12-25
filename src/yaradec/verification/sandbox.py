"""Linux gVisor coordinator for one-shot exact native verification jobs.

The coordinator is trusted infrastructure and must run on a dedicated Linux host.
The scanner receives only a per-job read-only directory. It never receives service
credentials, storage identifiers, a Docker socket, or a reusable workspace.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from yaradec.production.models import Policy, RecoveryResult
from yaradec.verification.attestation import (
    AttestationError,
    SandboxAttestation,
    policy_digest,
)
from yaradec.verification.trust import host_binding, trusted_attestation

YARA_VERSION = "4.5.8"
YARA_COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"
DEFAULT_IMAGE = "yaradec-native-sandbox:4.5.8-phase12"
NAMESPACE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


class SandboxUnavailable(RuntimeError):
    """The configured host cannot prove the required sandbox preconditions."""


class SandboxFailure(RuntimeError):
    """The isolated job failed or emitted an invalid result."""


@dataclass(frozen=True)
class SandboxStatus:
    available: bool
    category: str
    runtime: str = "runsc"
    image_id: str | None = None
    attestation_id: str | None = None
    attestation: SandboxAttestation | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.available,
            "category": self.category,
            "runtime": self.runtime,
            "image_id": self.image_id,
            "attestation_id": self.attestation_id,
        }


def sandbox_policy(policy: Policy) -> dict[str, Any]:
    """Canonical security configuration bound into an accepted attestation."""
    memory = max(64, min(policy.memory_mb, 2048))
    temporary = max(16, min(policy.max_output_bytes // 1024**2 + 8, 128))
    return {
        "revision": "phase12-native-policy-v1",
        "runtime": "runsc",
        "network": "none",
        "root_filesystem": "read-only",
        "capabilities": [],
        "no_new_privileges": True,
        "pids_limit": 32,
        "memory_mb": memory,
        "memory_swap_mb": memory,
        "cpus": 1,
        "uid": 10001,
        "gid": 10001,
        "temporary_mib": temporary,
        "temporary_options": ["nosuid", "nodev", "noexec"],
        "input_mount": "read-only-single-job",
        "wall_seconds": min(policy.job_seconds, 300),
        "output_bytes": policy.max_output_bytes,
        "container_reuse": False,
        "cleanup": "forced-finally",
    }


def status(policy: Policy | None = None) -> SandboxStatus:
    """Require live Linux/runsc/image identity and matching recent test attestation."""
    if sys.platform != "linux":
        return SandboxStatus(False, "LINUX_HOST_REQUIRED")
    policy = policy or Policy()
    expected = os.environ.get("YARADEC_SANDBOX_IMAGE_ID")
    if not expected or not expected.startswith("sha256:"):
        return SandboxStatus(False, "IMAGE_ATTESTATION_REQUIRED")
    try:
        runtimes = json.loads(
            subprocess.run(
                ["docker", "info", "--format", "{{json .Runtimes}}"],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout
        )
        runtime = runtimes.get("runsc")
        if not isinstance(runtime, dict):
            return SandboxStatus(False, "RUNSC_RUNTIME_UNAVAILABLE")
        runtime_path = runtime.get("path")
        if not isinstance(runtime_path, str) or not runtime_path:
            return SandboxStatus(False, "RUNSC_RUNTIME_UNAVAILABLE")
        runtime_version = subprocess.run(
            [runtime_path, "--version"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
        actual = subprocess.run(
            ["docker", "image", "inspect", image_reference(), "--format", "{{.Id}}"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return SandboxStatus(False, "SANDBOX_PROBE_FAILED")
    if actual != expected:
        return SandboxStatus(False, "IMAGE_ATTESTATION_MISMATCH", image_id=actual or None)
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        return SandboxStatus(False, "CGROUP_V2_REQUIRED", image_id=actual)
    attestation_path = os.environ.get("YARADEC_SANDBOX_ATTESTATION")
    if not attestation_path:
        return SandboxStatus(False, "ATTESTATION_REQUIRED", image_id=actual)
    try:
        signature = os.environ.get("YARADEC_SANDBOX_SIGNATURE")
        trust = os.environ.get("YARADEC_SANDBOX_TRUST")
        if not signature or not trust:
            raise AttestationError("EXPLICIT_ATTESTATION_TRUST_REQUIRED")
        attestation = trusted_attestation(
            Path(attestation_path),
            Path(signature),
            Path(trust),
            host_binding(),
            expected_image=actual,
            expected_policy=policy_digest(sandbox_policy(policy)),
            runtime_version=runtime_version,
            host_architecture=platform.machine(),
            host_kernel=platform.release(),
        )
    except (AttestationError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        return SandboxStatus(False, str(exc), image_id=actual)
    return SandboxStatus(
        True,
        "AVAILABLE",
        image_id=actual,
        attestation_id=attestation.identifier,
        attestation=attestation,
    )


def image_reference() -> str:
    return os.environ.get("YARADEC_SANDBOX_IMAGE", DEFAULT_IMAGE)


def verification_samples(recovery: RecoveryResult, maximum: int) -> list[bytes]:
    """Create a deterministic finite corpus from recovered literal source text."""
    values: list[bytes] = [b"", b"\x00", b"ordinary text", b"\x7fELF"]
    quoted = re.compile(r'"((?:[^"\\]|\\.){1,4096})"')
    for source in recovery.sources.values():
        for encoded in quoted.findall(source):
            try:
                value = bytes(encoded, "utf-8").decode("unicode_escape").encode("latin1")
            except (UnicodeDecodeError, UnicodeEncodeError):
                continue
            values.extend((value, value + b"\x00tail", value * 2, b"\x7fELF" + value))
    unique: list[bytes] = []
    seen: set[str] = set()
    total = 0
    for value in values:
        key = hashlib.sha256(value).hexdigest()
        if key in seen or len(value) > 1024 * 1024 or total + len(value) > 8 * 1024 * 1024:
            continue
        seen.add(key)
        unique.append(value)
        total += len(value)
        if len(unique) >= maximum:
            break
    return unique


def verify(
    artifact: bytes,
    recovery: RecoveryResult,
    policy: Policy,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    current = status(policy)
    if not current.available:
        raise SandboxUnavailable(current.category)
    manifest = recovery.compilation_manifest
    if manifest.get("externals"):
        raise SandboxFailure("EXTERNAL_VALUES_REQUIRED")
    sources = _validated_sources(recovery)
    samples = verification_samples(recovery, policy.max_samples)
    root = Path(os.environ.get("YARADEC_SANDBOX_WORK_ROOT", "/var/lib/yaradec-native"))
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix="job-", dir=root) as directory:
        job = Path(directory)
        (job / "samples").mkdir(mode=0o700)
        (job / "original.yarc").write_bytes(artifact)
        arguments: list[str] = []
        for index, (namespace, source) in enumerate(sources):
            name = f"source-{index:04d}.yar"
            (job / name).write_text(source)
            container_path = f"/input/{name}"
            arguments.append(
                f"{namespace}:{container_path}" if namespace != "default" else container_path
            )
        (job / "source-arguments").write_text("\n".join(arguments) + "\n")
        for index, sample in enumerate(samples):
            (job / "samples" / f"sample-{index:04d}.bin").write_bytes(sample)
        for staged_path in job.rglob("*"):
            if staged_path.is_file():
                staged_path.chmod(0o444)
            elif staged_path.is_dir():
                staged_path.chmod(0o755)
        job.chmod(0o755)
        report = _run_job(job, policy, cancel_check, current.image_id)
    return _validate(report, hashlib.sha256(artifact).hexdigest(), len(samples), current)


def _validated_sources(recovery: RecoveryResult) -> list[tuple[str, str]]:
    declared = recovery.compilation_manifest.get("namespaces")
    if not isinstance(declared, list) or not declared:
        raise SandboxFailure("INVALID_SOURCE_MANIFEST")
    result = []
    for item in declared:
        if not isinstance(item, dict):
            raise SandboxFailure("INVALID_SOURCE_MANIFEST")
        namespace = item.get("namespace")
        key = item.get("source_key")
        if not isinstance(namespace, str) or not NAMESPACE.fullmatch(namespace):
            raise SandboxFailure("INVALID_NAMESPACE")
        source = recovery.sources.get(key) if isinstance(key, str) else None
        if not isinstance(source, str) or len(source.encode()) > 16 * 1024 * 1024:
            raise SandboxFailure("INVALID_SOURCE_BUNDLE")
        result.append((namespace, source))
    return result


def _command(job: Path, policy: Policy, name: str, image_id: str | None = None) -> list[str]:
    configured = sandbox_policy(policy)
    return [
        "docker",
        "run",
        "--rm",
        "--name",
        name,
        "--runtime",
        "runsc",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        str(configured["pids_limit"]),
        "--memory",
        f"{configured['memory_mb']}m",
        "--memory-swap",
        f"{configured['memory_swap_mb']}m",
        "--cpus",
        str(configured["cpus"]),
        "--user",
        "10001:10001",
        "--tmpfs",
        f"/tmp:rw,nosuid,nodev,noexec,size={configured['temporary_mib']}m,"
        "mode=700,uid=10001,gid=10001",
        "--mount",
        f"type=bind,src={job.resolve()},dst=/input,readonly",
        "--entrypoint",
        "/opt/yaradec/job",
        image_id or image_reference(),
    ]


def _run_job(
    job: Path,
    policy: Policy,
    cancel_check: Callable[[], bool] | None,
    image_id: str | None = None,
) -> dict[str, Any]:
    name = "yaradec-native-" + uuid.uuid4().hex
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(
            _command(job, policy, name, image_id), stdout=stdout, stderr=stderr
        )
        deadline = time.monotonic() + min(policy.job_seconds, 300)
        try:
            while process.poll() is None:
                if cancel_check and cancel_check():
                    process.terminate()
                    raise SandboxFailure("CANCELLED")
                if time.monotonic() >= deadline:
                    process.kill()
                    raise SandboxFailure("TIMEOUT")
                if max(os.fstat(stdout.fileno()).st_size, os.fstat(stderr.fileno()).st_size) > (
                    policy.max_output_bytes
                ):
                    process.kill()
                    raise SandboxFailure("OUTPUT_LIMIT_EXCEEDED")
                time.sleep(0.05)
            if process.returncode != 0:
                stderr.seek(0)
                category = stderr.read(65536).decode(errors="replace").splitlines()[:1]
                raise SandboxFailure("SCANNER_FAILED" + (":" + category[0] if category else ""))
            stdout.seek(0)
            payload = stdout.read(policy.max_output_bytes + 1)
            if len(payload) > policy.max_output_bytes:
                raise SandboxFailure("OUTPUT_LIMIT_EXCEEDED")
            try:
                value = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise SandboxFailure("INVALID_JSON_OUTPUT") from exc
            if not isinstance(value, dict):
                raise SandboxFailure("INVALID_OUTPUT_TYPE")
            return value
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=10)
            subprocess.run(
                ["docker", "rm", "-f", name],
                capture_output=True,
                timeout=10,
                check=False,
            )


def _validate(
    report: dict[str, Any], original_sha: str, sample_count: int, current: SandboxStatus
) -> dict[str, Any]:
    engine = report.get("engine")
    comparison = report.get("comparison")
    if report.get("schema") != "yaradec.exact-runtime-comparison/v1":
        raise SandboxFailure("UNEXPECTED_SCHEMA")
    if not isinstance(engine, dict) or engine.get("version") != YARA_VERSION:
        raise SandboxFailure("YARA_VERSION_MISMATCH")
    if engine.get("commit") != YARA_COMMIT or engine.get("arena_file_version") != 21:
        raise SandboxFailure("YARA_BUILD_MISMATCH")
    if report.get("original_rules_sha256") != original_sha or not isinstance(comparison, dict):
        raise SandboxFailure("INPUT_ATTESTATION_MISMATCH")
    if comparison.get("samples") != sample_count or comparison.get("scan_errors") != 0:
        raise SandboxFailure("INCOMPLETE_NATIVE_OBSERVATIONS")
    agreed = comparison.get("agreed")
    if not isinstance(agreed, int) or agreed < 0 or agreed > sample_count:
        raise SandboxFailure("INVALID_AGREEMENT_COUNT")
    verified = agreed == sample_count and not comparison.get("disagreements")
    return {
        "schema": "yaradec.native-verification/v1",
        "status": "VERIFIED" if verified else "DISAGREEMENT",
        "checks": [
            {"property": "compile", "passed": True, "engine": f"yara-{YARA_VERSION}"},
            {"property": "runtime", "passed": verified, "samples": sample_count},
        ],
        "engine": engine,
        "sandbox": current.to_dict(),
        "sandbox_attestation": current.attestation.to_dict() if current.attestation else None,
        "comparison": comparison,
        "limitations": [
            "Finite recorded samples are not a universal equivalence proof.",
            "gVisor reduces host-kernel exposure but is not an unconditional security boundary.",
        ],
    }
