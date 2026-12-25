from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from tests.production.test_attestation import IMAGE, POLICY, record

from yaradec.verification.attestation import AttestationError
from yaradec.verification.trust import trusted_attestation

NOW = datetime(2026, 11, 26, 12, 1, tzinfo=UTC)
BINDING = {
    "host_id": "e" * 64,
    "docker_id": "owned-daemon",
    "docker_version": "29.1.3",
    "cgroup_driver": "systemd",
    "cgroup_version": "2",
    "controllers": ["cpu", "memory", "pids"],
    "runtime_sha256": "f" * 64,
}


@pytest.fixture
def signed(tmp_path: Path):  # type: ignore[no-untyped-def]
    def run(*args: str) -> None:
        subprocess.run(args, check=True, capture_output=True, timeout=10)

    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private))
    run("openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public))
    key_id = hashlib.sha256(public.read_bytes()).hexdigest()
    raw = record()
    raw.update(
        schema="yaradec.sandbox-attestation/v2",
        isolation_test_suite_sha256="d" * 64,
        execution_binding=BINDING,
        signing_key_sha256=key_id,
        expires_at="2026-12-01T12:00:00+00:00",
        cgroup_configuration={
            "version": 2,
            "driver": "systemd",
            "cpu": True,
            "memory": True,
            "pids": True,
        },
        filesystem_restrictions={
            "root": "read-only",
            "input": "single-job-read-only",
            "temporary": "bounded-nosuid-nodev-noexec",
        },
        network_restrictions={"mode": "none", "egress": "PASS"},
    )
    trust = {
        "schema": "yaradec.attestation-trust/v1",
        "isolation_test_suite_sha256": "d" * 64,
        "keys": {
            key_id: {
                "public_key": public.name,
                "revoked": False,
                "host_ids": [BINDING["host_id"]],
                "not_before": "2026-11-25T00:00:00+00:00",
                "expires_at": "2026-12-02T00:00:00+00:00",
            }
        },
    }

    def save(value: object = raw) -> None:
        (tmp_path / "record.json").write_text(json.dumps(value))
        run(
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(private),
            "-rawin",
            "-in",
            str(tmp_path / "record.json"),
            "-out",
            str(tmp_path / "signature"),
        )
        (tmp_path / "trust.json").write_text(json.dumps(trust))

    save()
    return tmp_path, raw, trust, save


def verify(root: Path, binding: dict[str, object] | None = None):  # type: ignore[no-untyped-def]
    return trusted_attestation(
        root / "record.json",
        root / "signature",
        root / "trust.json",
        binding or BINDING,
        expected_image=IMAGE,
        expected_policy=POLICY,
        runtime_version="runsc version release-20261120.0",
        host_architecture="aarch64",
        host_kernel="6.8.0-test",
        now=NOW,
    )


def test_explicit_trust_and_host_binding(signed) -> None:  # type: ignore[no-untyped-def]
    root, raw, trust, save = signed
    accepted = verify(root)
    assert accepted.schema.endswith("/v2") and accepted.execution_binding == BINDING
    assert accepted.to_dict()["signing_key_sha256"] == raw["signing_key_sha256"]
    for field in BINDING:
        changed = {**BINDING, field: "different"}
        with pytest.raises(AttestationError):
            verify(root, changed)


@pytest.mark.parametrize(
    "mutation",
    [
        "signature",
        "payload",
        "untrusted",
        "revoked",
        "key",
        "expired-key",
        "expired-record",
        "future",
        "missing",
        "filesystem",
        "network",
        "cgroups",
        "image",
        "policy",
        "runtime",
        "yara",
        "tests",
        "malformed",
        "schema",
    ],
)
def test_tampered_stale_malformed_fail_closed(signed, mutation: str) -> None:  # type: ignore[no-untyped-def]
    root, original, trust, save = signed
    raw = copy.deepcopy(original)
    key = trust["keys"][raw["signing_key_sha256"]]
    if mutation == "untrusted":
        trust["keys"] = {}
    elif mutation == "revoked":
        key["revoked"] = True
    elif mutation == "expired-key":
        key["expires_at"] = "2026-11-26T12:00:00+00:00"
    elif mutation == "expired-record":
        raw["expires_at"] = "2026-11-26T12:00:00+00:00"
    elif mutation == "future":
        raw["last_successful_verification"] = "2026-11-27T12:00:00+00:00"
    elif mutation == "missing":
        raw.pop("execution_binding")
    elif mutation == "filesystem":
        raw["filesystem_restrictions"]["root"] = "writable"
    elif mutation == "network":
        raw["network_restrictions"]["mode"] = "host"
    elif mutation == "cgroups":
        raw["cgroup_configuration"]["cpu"] = False
    elif mutation == "image":
        raw["image_digest"] = "sha256:" + "9" * 64
    elif mutation == "policy":
        raw["security_policy_digest"] = "0" * 64
    elif mutation == "runtime":
        raw["runtime_version"] = "other"
    elif mutation == "yara":
        raw["yara_runtime"]["commit"] = "wrong"
    elif mutation == "tests":
        raw["isolation_tests"].pop("network_egress")
    elif mutation == "schema":
        raw["schema"] = "yaradec.sandbox-attestation/v1"
    save(raw)
    if mutation == "signature":
        (root / "signature").write_bytes(b"x" * 64)
    elif mutation == "payload":
        (root / "record.json").write_text(json.dumps({**raw, "accepted": False}))
    elif mutation == "key":
        (root / "public.pem").write_bytes(b"not a key")
    elif mutation == "malformed":
        (root / "trust.json").write_text("[]")
    with pytest.raises(AttestationError):
        verify(root)
