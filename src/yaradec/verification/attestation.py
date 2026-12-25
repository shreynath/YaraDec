"""Strict, local validation for executed native-sandbox security evidence."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SCHEMA = "yaradec.sandbox-attestation/v1"
SUITE_REVISION = "phase13-isolation-v1"
REQUIRED_TESTS = (
    "prohibited_host_path",
    "credentials_and_other_tenant",
    "network_egress",
    "cpu_limit",
    "memory_limit",
    "process_limit",
    "wall_timeout",
    "scanner_crash_containment",
    "output_limit",
    "temporary_cleanup",
    "no_false_verification",
    "concurrent_job_isolation",
)


class AttestationError(ValueError):
    """Attestation is absent, stale, inconsistent, or incomplete."""


@dataclass(frozen=True)
class SandboxAttestation:
    runtime_implementation: str
    runtime_version: str
    host_architecture: str
    host_kernel: str
    image_digest: str
    yara_runtime: dict[str, Any]
    security_policy_digest: str
    cgroup_configuration: dict[str, Any]
    filesystem_restrictions: dict[str, Any]
    network_restrictions: dict[str, Any]
    isolation_test_suite_revision: str
    isolation_tests: dict[str, str]
    last_successful_verification: str
    environment_limitations: list[str]
    accepted: bool
    schema: str = SCHEMA
    execution_binding: dict[str, Any] | None = None
    signing_key_sha256: str | None = None
    expires_at: str | None = None
    signed_payload_sha256: str | None = None

    @property
    def identifier(self) -> str:
        return self.signed_payload_sha256 or hashlib.sha256(_canonical(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            **(
                {
                    "execution_binding": self.execution_binding,
                    "signing_key_sha256": self.signing_key_sha256,
                    "expires_at": self.expires_at,
                    "signed_payload_sha256": self.signed_payload_sha256,
                }
                if self.execution_binding is not None
                else {}
            ),
            "schema": self.schema,
            "runtime_implementation": self.runtime_implementation,
            "runtime_version": self.runtime_version,
            "host_architecture": self.host_architecture,
            "host_kernel": self.host_kernel,
            "image_digest": self.image_digest,
            "yara_runtime": self.yara_runtime,
            "security_policy_digest": self.security_policy_digest,
            "cgroup_configuration": self.cgroup_configuration,
            "filesystem_restrictions": self.filesystem_restrictions,
            "network_restrictions": self.network_restrictions,
            "isolation_test_suite_revision": self.isolation_test_suite_revision,
            "isolation_tests": self.isolation_tests,
            "last_successful_verification": self.last_successful_verification,
            "environment_limitations": self.environment_limitations,
            "accepted": self.accepted,
        }


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def policy_digest(policy: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(policy)).hexdigest()


def load_attestation(
    path: Path,
    *,
    expected_image: str,
    expected_policy: str,
    runtime_version: str | None = None,
    host_architecture: str | None = None,
    host_kernel: str | None = None,
    now: datetime | None = None,
) -> SandboxAttestation:
    try:
        raw = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise AttestationError("ATTESTATION_UNREADABLE") from exc
    if not isinstance(raw, dict) or raw.get("schema") != SCHEMA:
        raise AttestationError("ATTESTATION_SCHEMA_INVALID")
    required_maps = (
        "yara_runtime",
        "cgroup_configuration",
        "filesystem_restrictions",
        "network_restrictions",
        "isolation_tests",
    )
    if any(not isinstance(raw.get(key), dict) for key in required_maps):
        raise AttestationError("ATTESTATION_FIELDS_INVALID")
    if not isinstance(raw.get("environment_limitations"), list):
        raise AttestationError("ATTESTATION_FIELDS_INVALID")
    try:
        record = SandboxAttestation(
            runtime_implementation=str(raw["runtime_implementation"]),
            runtime_version=str(raw["runtime_version"]),
            host_architecture=str(raw["host_architecture"]),
            host_kernel=str(raw["host_kernel"]),
            image_digest=str(raw["image_digest"]),
            yara_runtime=dict(raw["yara_runtime"]),
            security_policy_digest=str(raw["security_policy_digest"]),
            cgroup_configuration=dict(raw["cgroup_configuration"]),
            filesystem_restrictions=dict(raw["filesystem_restrictions"]),
            network_restrictions=dict(raw["network_restrictions"]),
            isolation_test_suite_revision=str(raw["isolation_test_suite_revision"]),
            isolation_tests={str(k): str(v) for k, v in raw["isolation_tests"].items()},
            last_successful_verification=str(raw["last_successful_verification"]),
            environment_limitations=[str(v) for v in raw["environment_limitations"]],
            accepted=raw["accepted"] is True,
        )
    except KeyError as exc:
        raise AttestationError("ATTESTATION_FIELDS_MISSING") from exc
    if not record.accepted or record.runtime_implementation != "runsc":
        raise AttestationError("ATTESTATION_NOT_ACCEPTED")
    if record.image_digest != expected_image:
        raise AttestationError("ATTESTATION_IMAGE_MISMATCH")
    if record.security_policy_digest != expected_policy:
        raise AttestationError("ATTESTATION_POLICY_MISMATCH")
    if record.isolation_test_suite_revision != SUITE_REVISION:
        raise AttestationError("ATTESTATION_SUITE_MISMATCH")
    if any(record.isolation_tests.get(name) != "PASS" for name in REQUIRED_TESTS):
        raise AttestationError("ATTESTATION_TESTS_INCOMPLETE")
    if record.environment_limitations:
        raise AttestationError("ATTESTATION_ENVIRONMENT_LIMITED")
    yara = record.yara_runtime
    pinned = {
        ("4.5.8", "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8", 21),
        ("4.5.2", "688268d83983a0d61bb68ef3d8dfd28102b7d1b4", 21),
        ("4.2.0", "136794355c51242b595af42309a234846d534e8b", 19),
    }
    identity = (yara.get("version"), yara.get("commit"), yara.get("arena_file_version"))
    if identity not in pinned:
        raise AttestationError("ATTESTATION_YARA_BUILD_MISMATCH")
    if record.cgroup_configuration.get("version") != 2:
        raise AttestationError("ATTESTATION_CGROUP_MISMATCH")
    if runtime_version is not None and record.runtime_version != runtime_version:
        raise AttestationError("ATTESTATION_RUNTIME_CHANGED")
    if host_architecture is not None and record.host_architecture != host_architecture:
        raise AttestationError("ATTESTATION_HOST_CHANGED")
    if host_kernel is not None and record.host_kernel != host_kernel:
        raise AttestationError("ATTESTATION_HOST_CHANGED")
    try:
        verified = datetime.fromisoformat(record.last_successful_verification)
        if verified.tzinfo is None:
            raise ValueError()
    except ValueError as exc:
        raise AttestationError("ATTESTATION_TIME_INVALID") from exc
    current = now or datetime.now(UTC)
    if verified > current + timedelta(minutes=5) or current - verified > timedelta(days=30):
        raise AttestationError("ATTESTATION_STALE")
    return record
