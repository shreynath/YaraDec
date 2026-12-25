from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from yaradec.intake import commitment
from yaradec.pilot.records import TASKS, sessions
from yaradec.pilot.workflow import (
    evaluate,
    export_bundle,
    load,
    reveal,
    sha,
    validate_bundle,
    verify_attempt,
)

FIXTURE = Path("tests/fixtures/production_namespaced.yarc")


def provenance() -> dict[str, object]:
    return {
        "schema": "yaradec.provenance/v3",
        "artifact_sha256": sha(FIXTURE.read_bytes()),
        "participant_id": "internal-control",
        "producer_identifier": "yaradec",
        "provenance_class": "C",
        "acquisition_date": "2026-11-26",
        "claimed_yara_version": "4.5.8",
        "build_platform": None,
        "compilation_method": None,
        "permission_to_analyze": True,
        "permission_to_retain": False,
        "permission_to_disclose_results": True,
        "permission_to_redistribute": False,
        "retain_recovered_source": False,
        "source_ground_truth_available": False,
        "ground_truth_commitment": None,
        "confidentiality_restrictions": "LOCAL_SECRET",
        "provenance_evidence_type": "internal-control",
        "authorization_reference": "test-owned",
        "known_fixture_reuse": True,
        "overlap_review": "internal-control",
        "submission_timestamp": "2026-11-26T12:00:00+00:00",
    }


def write(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value))
    return path


def test_seal_privacy_consent_corruption_and_repeated_attempt(tmp_path: Path) -> None:
    p = write(tmp_path / "provenance.json", provenance())
    ledger = tmp_path / "ledger"
    root = evaluate(FIXTURE, p, ledger, exact=True)
    first = verify_attempt(root)
    assert first["attempt"]["metadata"]["verification"]["structural"] == "PASSED"
    assert first["attempt"]["metadata"]["verification"]["runtime"] == "ISOLATION_UNAVAILABLE"
    assert not (root / "input.bin").exists() and not (root / "private-recovery.json").exists()
    with pytest.raises(FileExistsError):
        evaluate(FIXTURE, p, ledger)
    consent = write(
        tmp_path / "consent.json",
        {
            "schema": "yaradec.export-consent/v1",
            "permission_to_share": True,
            "permitted_fields": ["tool", "recovery", "verification", "input_sha256"],
        },
    )
    bundle = export_bundle(root, consent, tmp_path / "bundle.json")
    assert "LOCAL_SECRET" not in json.dumps(bundle)
    assert "secret" not in json.dumps(bundle)
    assert "sources" not in json.dumps(bundle)
    validate_bundle(load(tmp_path / "bundle.json"))
    for bad in (
        {**bundle, "schema": "v99"},
        {**bundle, "signature": "invented"},
        {**bundle, "metadata": {}},
        {k: v for k, v in bundle.items() if k != "consent"},
    ):
        with pytest.raises(ValueError):
            validate_bundle(bad)
    modified = copy.deepcopy(bundle)
    modified["metadata"]["recovery"]["rule_count"] += 1
    with pytest.raises(ValueError, match="integrity"):
        validate_bundle(modified)
    second = evaluate(FIXTURE, p, ledger, adaptation="fix1")
    assert verify_attempt(second)["attempt"]["post_adaptation_of"] == first["seal"]
    assert verify_attempt(root) == first


def test_disclosure_denied_and_source_blinding(tmp_path: Path) -> None:
    ref = {"default": "rule truth { condition: true }"}
    p = provenance()
    p.update(
        permission_to_disclose_results=False,
        source_ground_truth_available=True,
        ground_truth_commitment=commitment(ref),
        retain_recovered_source=True,
    )
    manifest = write(tmp_path / "p.json", p)
    root = evaluate(FIXTURE, manifest, tmp_path / "ledger")
    reference = write(tmp_path / "ref.json", ref)
    reveal(root, reference, tmp_path / "review.json")
    assert load(tmp_path / "review.json")["commitment_matches"]
    with pytest.raises(ValueError, match="disclosure"):
        export_bundle(root, tmp_path / "absent-consent", tmp_path / "bundle")
    altered = write(tmp_path / "altered.json", {"default": "different"})
    with pytest.raises(ValueError, match="commitment"):
        reveal(root, altered, tmp_path / "review2")
    private = root / "private-recovery.json"
    private.chmod(0o600)
    private.write_text("{}")
    with pytest.raises(ValueError, match="private recovery"):
        verify_attempt(root)


@pytest.mark.parametrize(
    "change",
    [
        {"provenance_class": "invented"},
        {"permission_to_analyze": 1},
        {"ground_truth": "secret answer"},
        {"artifact_sha256": "0" * 64},
        {"provenance_class": "B"},
        {"submission_timestamp": "2026-11-26"},
    ],
)
def test_invalid_intake_never_starts(tmp_path: Path, change: dict[str, object]) -> None:
    p = write(tmp_path / "p.json", {**provenance(), **change})
    with pytest.raises(ValueError):
        evaluate(FIXTURE, p, tmp_path / "ledger")
    assert not (tmp_path / "ledger").exists()


def test_failed_attempt_is_preserved(tmp_path: Path) -> None:
    bad = tmp_path / "bad"
    bad.write_bytes(b"YARA\x99\x0c" + b"\x00" * 128)
    p = provenance()
    p["artifact_sha256"] = sha(bad.read_bytes())
    root = evaluate(bad, write(tmp_path / "p.json", p), tmp_path / "ledger")
    assert verify_attempt(root)["attempt"]["metadata"]["recovery"]["status"] != "RECONSTRUCTED"
    with pytest.raises(FileExistsError):
        evaluate(bad, tmp_path / "p.json", tmp_path / "ledger")


def test_pilot_cannot_pass_failed_or_simulated_sessions(tmp_path: Path) -> None:
    base = {
        "schema": "yaradec.pilot-session/v2",
        "participant_id": "control",
        "external_participant": False,
        "authorization_confirmed": True,
        "mode": "local",
        "session_kind": "internal-simulation",
        "provenance_classes": ["C"],
        "started_at": "2026-11-26T12:00:00+00:00",
        "completed_at": "2026-11-26T12:01:00+00:00",
        "support_interventions": 0,
        "tasks": [
            {"task": t, "status": "completed", "seconds": 1, "notes": ""} for t in sorted(TASKS)
        ],
        **{
            k: []
            for k in [
                "errors",
                "unexpected_behavior",
                "documentation_confusion",
                "recovery_outcomes",
                "security_privacy_concerns",
                "suggested_improvements",
            ]
        },
    }
    for i in range(3):
        write(tmp_path / f"{i}.json", {**base, "participant_id": f"control-{i}"})
    assert sessions(tmp_path)["participants"] == 0
    assert sessions(tmp_path)["pilot_completed"] is False
    # Validation-only objects in temporary storage; never real pilot evidence.
    for i in range(3):
        bad = copy.deepcopy(base)
        bad.update(
            participant_id=f"mock-{i}",
            external_participant=True,
            session_kind="blocked",
            provenance_classes=["B"],
        )
        bad["tasks"][0]["status"] = "failed"
        write(tmp_path / f"{i}.json", bad)
    assert sessions(tmp_path)["pilot_completed"] is False
