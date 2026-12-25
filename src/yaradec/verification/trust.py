"""Operator-pinned signatures and execution-host binding; never automatic key trust."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from yaradec.production.storage import read_regular
from yaradec.verification.attestation import AttestationError, SandboxAttestation, load_attestation


def host_binding() -> dict[str, Any]:
    """Only a local Docker daemon is supported. Reboots require a new attestation."""

    def run(*args: str) -> str:
        return subprocess.run(
            args,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
            env={**os.environ, "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONTEXT": ""},
        ).stdout.strip()

    if os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock") != (
        "unix:///var/run/docker.sock"
    ) or os.environ.get("DOCKER_CONTEXT"):
        raise AttestationError("LOCAL_DOCKER_REQUIRED")
    info = json.loads(
        run("docker", "--host", "unix:///var/run/docker.sock", "info", "--format", "{{json .}}")
    )
    runtime = shutil.which(info["Runtimes"]["runsc"]["path"])
    if not runtime or not info.get("ID"):
        raise AttestationError("HOST_IDENTITY_UNAVAILABLE")
    identity = b"\0".join(
        read_regular(Path(p), 4096).strip()
        for p in ("/etc/machine-id", "/proc/sys/kernel/random/boot_id")
    )
    controllers = sorted(Path("/sys/fs/cgroup/cgroup.controllers").read_text().split())
    if not {"cpu", "memory", "pids"} <= set(controllers):
        raise AttestationError("CGROUP_CONTROLLERS_UNAVAILABLE")
    if info.get("KernelVersion") != platform.release():
        raise AttestationError("DOCKER_HOST_MISMATCH")
    return {
        "host_id": hashlib.sha256(identity).hexdigest(),
        "docker_id": info["ID"],
        "docker_version": info["ServerVersion"],
        "cgroup_driver": info["CgroupDriver"],
        "cgroup_version": str(info["CgroupVersion"]),
        "controllers": controllers,
        "runtime_sha256": hashlib.sha256(read_regular(Path(runtime), 256 * 1024**2)).hexdigest(),
    }


def _time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise AttestationError("TRUST_TIME_INVALID")
    try:
        result = datetime.fromisoformat(value)
        if result.tzinfo is None:
            raise ValueError()
        return result
    except ValueError as exc:
        raise AttestationError("TRUST_TIME_INVALID") from exc


def trusted_attestation(
    path: Path,
    signature: Path,
    trust_path: Path,
    binding: dict[str, Any],
    *,
    expected_image: str,
    expected_policy: str,
    runtime_version: str,
    host_architecture: str,
    host_kernel: str,
    now: datetime | None = None,
) -> SandboxAttestation:
    """Validate exact signed bytes against an independently provisioned trust file.

    The coordinator administrator owns the trust file and key material. Local root
    compromise and cloned machine/boot identities are outside this trust model.
    """
    current = now or datetime.now(UTC)
    try:
        payload = read_regular(path, 128 * 1024)
        sig = read_regular(signature, 128)
        raw = json.loads(payload)
        trust = json.loads(read_regular(trust_path, 128 * 1024))
        if not isinstance(raw, dict) or raw.get("schema") != "yaradec.sandbox-attestation/v2":
            raise AttestationError("SIGNED_ATTESTATION_V2_REQUIRED")
        if not isinstance(trust, dict) or trust.get("schema") != "yaradec.attestation-trust/v1":
            raise AttestationError("TRUST_SCHEMA_INVALID")
        if (
            raw.get("isolation_test_suite_sha256") != trust.get("isolation_test_suite_sha256")
            or not isinstance(raw.get("isolation_test_suite_sha256"), str)
            or len(raw["isolation_test_suite_sha256"]) != 64
        ):
            raise AttestationError("ISOLATION_SUITE_DIGEST_UNTRUSTED")
        key_id = raw.get("signing_key_sha256")
        keys = trust.get("keys")
        if not isinstance(keys, dict) or not isinstance(key_id, str) or key_id not in keys:
            raise AttestationError("SIGNING_KEY_UNTRUSTED")
        key = keys[key_id]
        if key.get("revoked") is not False:
            raise AttestationError("SIGNING_KEY_REVOKED")
        if not _time(key["not_before"]) <= current < _time(key["expires_at"]):
            raise AttestationError("SIGNING_KEY_EXPIRED")
        if binding.get("host_id") not in key.get("host_ids", []):
            raise AttestationError("SIGNING_KEY_HOST_UNTRUSTED")
        if raw.get("execution_binding") != binding:
            raise AttestationError("ATTESTATION_EXECUTION_HOST_MISMATCH")
        verified = _time(raw.get("last_successful_verification"))
        expires = _time(raw.get("expires_at"))
        if not verified <= current < expires or expires - verified > timedelta(days=30):
            raise AttestationError("ATTESTATION_EXPIRED")
        pem_path = trust_path.parent / key["public_key"]
        pem = read_regular(pem_path, 16384)
        if hashlib.sha256(pem).hexdigest() != key_id:
            raise AttestationError("TRUSTED_KEY_DIGEST_MISMATCH")
        if len(sig) != 64:
            raise AttestationError("ATTESTATION_SIGNATURE_INVALID")
        with tempfile.TemporaryDirectory(prefix="yaradec-signature-") as directory:
            root = Path(directory)
            for name, data in (("record", payload), ("signature", sig), ("key", pem)):
                (root / name).write_bytes(data)
            # Ed25519 SPKI DER must have its exact algorithm identifier and length.
            der = subprocess.run(
                ["openssl", "pkey", "-pubin", "-in", str(root / "key"), "-outform", "DER"],
                check=True,
                capture_output=True,
                timeout=10,
            ).stdout
            if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
                raise AttestationError("ED25519_KEY_REQUIRED")
            result = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(root / "key"),
                    "-rawin",
                    "-in",
                    str(root / "record"),
                    "-sigfile",
                    str(root / "signature"),
                ],
                capture_output=True,
                timeout=10,
            )
            if result.returncode:
                raise AttestationError("ATTESTATION_SIGNATURE_INVALID")
            legacy = dict(raw, schema="yaradec.sandbox-attestation/v1")
            (root / "validated").write_text(json.dumps(legacy))
            record = load_attestation(
                root / "validated",
                expected_image=expected_image,
                expected_policy=expected_policy,
                runtime_version=runtime_version,
                host_architecture=host_architecture,
                host_kernel=host_kernel,
                now=current,
            )
        if (
            record.cgroup_configuration
            != {
                "version": 2,
                "driver": binding["cgroup_driver"],
                "cpu": True,
                "memory": True,
                "pids": True,
            }
            or binding["cgroup_version"] != "2"
        ):
            raise AttestationError("ATTESTATION_CGROUP_MISMATCH")
        if record.filesystem_restrictions != {
            "root": "read-only",
            "input": "single-job-read-only",
            "temporary": "bounded-nosuid-nodev-noexec",
        } or record.network_restrictions != {"mode": "none", "egress": "PASS"}:
            raise AttestationError("ATTESTATION_RESTRICTIONS_INVALID")
        from dataclasses import replace

        return replace(
            record,
            schema=raw["schema"],
            execution_binding=binding,
            signing_key_sha256=key_id,
            expires_at=raw["expires_at"],
            signed_payload_sha256=hashlib.sha256(payload).hexdigest(),
        )
    except AttestationError:
        raise
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ) as exc:
        raise AttestationError("ATTESTATION_TRUST_VALIDATION_FAILED") from exc
