from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from yaradec.verification.attestation import (
    REQUIRED_TESTS,
    AttestationError,
    load_attestation,
)

IMAGE = "sha256:" + "a" * 64
POLICY = "b" * 64


def record() -> dict[str, object]:
    return {
        "schema": "yaradec.sandbox-attestation/v1",
        "runtime_implementation": "runsc",
        "runtime_version": "runsc version release-20261120.0",
        "host_architecture": "aarch64",
        "host_kernel": "6.8.0-test",
        "image_digest": IMAGE,
        "yara_runtime": {
            "version": "4.5.8",
            "commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
            "arena_file_version": 21,
        },
        "security_policy_digest": POLICY,
        "cgroup_configuration": {"version": 2, "cpu": True, "memory": True, "pids": True},
        "filesystem_restrictions": {"root": "read-only", "input": "read-only"},
        "network_restrictions": {"mode": "none", "egress": "blocked"},
        "isolation_test_suite_revision": "phase13-isolation-v1",
        "isolation_tests": {name: "PASS" for name in REQUIRED_TESTS},
        "last_successful_verification": "2026-11-26T12:00:00+00:00",
        "environment_limitations": [],
        "accepted": True,
    }


def write(path: Path, value: dict[str, object]) -> None:
    path.write_text(json.dumps(value))


def test_accepts_matching_recent_complete_attestation(tmp_path: Path) -> None:
    path = tmp_path / "attestation.json"
    write(path, record())
    result = load_attestation(
        path,
        expected_image=IMAGE,
        expected_policy=POLICY,
        runtime_version="runsc version release-20261120.0",
        host_architecture="aarch64",
        host_kernel="6.8.0-test",
        now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
    )
    assert result.accepted and len(result.identifier) == 64


@pytest.mark.parametrize(
    ("field", "value", "category"),
    [
        ("image_digest", "sha256:" + "c" * 64, "ATTESTATION_IMAGE_MISMATCH"),
        ("security_policy_digest", "d" * 64, "ATTESTATION_POLICY_MISMATCH"),
        ("accepted", False, "ATTESTATION_NOT_ACCEPTED"),
    ],
)
def test_rejects_mismatched_or_unaccepted_attestation(
    tmp_path: Path, field: str, value: object, category: str
) -> None:
    item = record()
    item[field] = value
    path = tmp_path / "attestation.json"
    write(path, item)
    with pytest.raises(AttestationError, match=category):
        load_attestation(
            path,
            expected_image=IMAGE,
            expected_policy=POLICY,
            now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
        )


def test_accepts_pinned_452_build_and_rejects_any_other(tmp_path: Path) -> None:
    item = record()
    yara = item["yara_runtime"]
    assert isinstance(yara, dict)
    yara["version"] = "4.5.2"
    yara["commit"] = "688268d83983a0d61bb68ef3d8dfd28102b7d1b4"
    path = tmp_path / "attestation.json"
    write(path, item)
    result = load_attestation(
        path,
        expected_image=IMAGE,
        expected_policy=POLICY,
        now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
    )
    assert result.yara_runtime["version"] == "4.5.2"
    yara["version"] = "4.5.0"
    write(path, item)
    with pytest.raises(AttestationError, match="ATTESTATION_YARA_BUILD_MISMATCH"):
        load_attestation(
            path,
            expected_image=IMAGE,
            expected_policy=POLICY,
            now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
        )


def test_rejects_missing_isolation_test_and_stale_evidence(tmp_path: Path) -> None:
    item = record()
    tests = item["isolation_tests"]
    assert isinstance(tests, dict)
    tests.pop("network_egress")
    path = tmp_path / "attestation.json"
    write(path, item)
    with pytest.raises(AttestationError, match="ATTESTATION_TESTS_INCOMPLETE"):
        load_attestation(
            path,
            expected_image=IMAGE,
            expected_policy=POLICY,
            now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
        )
    item = record()
    item["last_successful_verification"] = "2026-09-01T00:00:00+00:00"
    write(path, item)
    with pytest.raises(AttestationError, match="ATTESTATION_STALE"):
        load_attestation(
            path,
            expected_image=IMAGE,
            expected_policy=POLICY,
            now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
        )


def test_420_requires_own_commit_and_format_identity(tmp_path: Path) -> None:
    item = record()
    item["yara_runtime"] = {
        "version": "4.2.0",
        "commit": "136794355c51242b595af42309a234846d534e8b",
        "arena_file_version": 19,
    }
    path = tmp_path / "legacy-attestation.json"
    write(path, item)
    assert (
        load_attestation(
            path,
            expected_image=IMAGE,
            expected_policy=POLICY,
            now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
        ).yara_runtime["arena_file_version"]
        == 19
    )
    item["yara_runtime"]["arena_file_version"] = 21
    write(path, item)
    with pytest.raises(AttestationError, match="ATTESTATION_YARA_BUILD_MISMATCH"):
        load_attestation(
            path,
            expected_image=IMAGE,
            expected_policy=POLICY,
            now=datetime(2026, 11, 26, 12, 1, tzinfo=UTC),
        )
