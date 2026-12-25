from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from yaradec.production.models import Policy
from yaradec.production.recovery import recover_artifact
from yaradec.verification.sandbox import (
    SandboxFailure,
    SandboxStatus,
    _command,
    _validate,
    status,
    verification_samples,
)


@pytest.fixture
def recovered():  # type: ignore[no-untyped-def]
    data = Path("tests/fixtures/production_namespaced.yarc").read_bytes()
    return data, recover_artifact(data)


def test_command_is_one_shot_and_default_deny(tmp_path: Path) -> None:
    command = _command(tmp_path, Policy(), "controlled-name")
    rendered = " ".join(command)
    for required in (
        "--runtime runsc",
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "no-new-privileges",
        "--pids-limit 32",
        "--memory 1024m",
        "--user 10001:10001",
        "dst=/input,readonly",
    ):
        assert required in rendered
    assert "YARADEC_DATABASE_URL" not in rendered
    assert "YARADEC_S3" not in rendered
    assert "docker.sock" not in rendered


def test_sample_corpus_is_bounded_and_deterministic(recovered) -> None:  # type: ignore[no-untyped-def]
    _, recovery = recovered
    first = verification_samples(recovery, 64)
    assert first == verification_samples(recovery, 64)
    assert len(first) <= 64
    assert sum(map(len, first)) <= 8 * 1024 * 1024
    assert b"secret" in first


def test_output_attestation_and_disagreement(recovered) -> None:  # type: ignore[no-untyped-def]
    data, _ = recovered
    report = {
        "schema": "yaradec.exact-runtime-comparison/v1",
        "engine": {
            "version": "4.5.8",
            "commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
            "arena_file_version": 21,
        },
        "original_rules_sha256": hashlib.sha256(data).hexdigest(),
        "comparison": {
            "samples": 2,
            "agreed": 2,
            "scan_errors": 0,
            "disagreements": [],
        },
    }
    result = _validate(report, hashlib.sha256(data).hexdigest(), 2, SandboxStatus(True, "x"))
    assert result["status"] == "VERIFIED"
    assert result["sandbox_attestation"] is None
    report["engine"]["commit"] = "wrong"
    with pytest.raises(SandboxFailure, match="YARA_BUILD_MISMATCH"):
        _validate(report, hashlib.sha256(data).hexdigest(), 2, SandboxStatus(True, "x"))


def test_policy_caps_command_resources(tmp_path: Path) -> None:
    command = _command(
        tmp_path,
        replace(Policy(), memory_mb=4096, max_output_bytes=1024 * 1024 * 1024),
        "name",
    )
    rendered = " ".join(command)
    assert "--memory 2048m" in rendered
    assert "size=128m" in rendered


def test_current_host_keeps_native_verification_closed() -> None:
    current = status()
    if current.available:
        pytest.skip("this host has a fully attested runsc configuration")
    assert current.category != "AVAILABLE"
