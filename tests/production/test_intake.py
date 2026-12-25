from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from yaradec.intake import IntakeError, commitment, evaluate_manifest, reveal_ground_truth


def test_authorized_blinded_intake_and_reveal(tmp_path: Path) -> None:
    artifact = tmp_path / "rules.bin"
    artifact.write_bytes(Path("tests/fixtures/production_namespaced.yarc").read_bytes())
    bundle = {"alpha.yar": "rule A { condition: true }"}
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "yaradec.independent-intake/v2",
                "artifacts": [
                    {
                        "artifact_path": artifact.name,
                        "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                        "submitting_organization": "controlled-test",
                        "authorization_status": "authorized",
                        "acquisition_date": "2026-11-24",
                        "claimed_yara_release": None,
                        "compilation_environment": None,
                        "redistribution": "prohibited",
                        "source_available": True,
                        "retention_allowed": False,
                        "provenance_class": "C",
                        "producer_identifier": "project-controlled-fixture",
                        "authorization_basis": "project-authored test fixture",
                        "processing_mode": "local-only",
                        "result_retention": "private-evaluation",
                        "ground_truth_commitment": commitment(bundle),
                    }
                ],
            }
        )
    )
    report = evaluate_manifest(manifest, tmp_path / "private")
    assert report["accepted"] == 1
    row = report["results"][0]
    assert row["recoveries"][0]["status"] == "RECONSTRUCTED"
    assert row["source_ground_truth_revealed"] is False
    assert row["raw_artifact_retained"] is False
    assert row["independently_produced"] is False
    assert report["independent_accepted"] == 0
    assert "artifact_path" not in row["provenance"]
    reveal = tmp_path / "reveal.json"
    reveal.write_text(json.dumps({row["artifact_sha256"]: bundle}))
    result = reveal_ground_truth(
        tmp_path / "private" / "evaluation.json", reveal, tmp_path / "revealed.json"
    )
    assert result["results"][0]["status"] == "COMMITMENT_MATCH"
    assert result["results"][0]["private_first_attempt_hash_matches"] is True
    assert result["results"][0]["semantic_equivalence"] == "NOT_CLAIMED"


def test_rejects_hash_mismatch_and_unauthorized(tmp_path: Path) -> None:
    artifact = tmp_path / "rules"
    artifact.write_bytes(b"data")
    manifest = tmp_path / "manifest.json"
    base = {
        "artifact_path": artifact.name,
        "artifact_sha256": "0" * 64,
        "submitting_organization": "test",
        "authorization_status": "not-authorized",
        "acquisition_date": "2026-11-24",
        "claimed_yara_release": None,
        "compilation_environment": None,
        "redistribution": "prohibited",
        "source_available": False,
        "retention_allowed": False,
        "provenance_class": "A",
        "producer_identifier": "external-test-producer",
        "authorization_basis": "controlled unit test authorization",
        "processing_mode": "local-only",
        "result_retention": "aggregate-only",
    }
    authorized = {**base, "authorization_status": "authorized"}
    manifest.write_text(
        json.dumps({"schema": "yaradec.independent-intake/v2", "artifacts": [base, authorized]})
    )
    report = evaluate_manifest(manifest, tmp_path / "output")
    assert report["accepted"] == 0 and report["rejected"] == 2


def test_requires_explicit_provenance_class_and_preserves_first_attempt(tmp_path: Path) -> None:
    artifact = tmp_path / "rules"
    artifact.write_bytes(Path("tests/fixtures/production_namespaced.yarc").read_bytes())
    item = {
        "artifact_path": artifact.name,
        "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "submitting_organization": "controlled-test",
        "authorization_status": "authorized",
        "authorization_basis": "project-owned fixture",
        "acquisition_date": "2026-11-26",
        "claimed_yara_release": "4.5.8",
        "compilation_environment": "project test image",
        "redistribution": "prohibited",
        "source_available": False,
        "retention_allowed": False,
        "producer_identifier": "controlled",
        "processing_mode": "local-only",
        "result_retention": "aggregate-only",
    }
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps({"schema": "yaradec.independent-intake/v2", "artifacts": [item]})
    )
    report = evaluate_manifest(manifest, tmp_path / "output")
    assert report["rejected"] == 1
    item["provenance_class"] = "C"
    manifest.write_text(
        json.dumps({"schema": "yaradec.independent-intake/v2", "artifacts": [item]})
    )
    accepted = evaluate_manifest(manifest, tmp_path / "accepted")
    assert accepted["provenance_counts"] == {"A": 0, "B": 0, "C": 1}
    with pytest.raises(IntakeError, match="first-attempt"):
        evaluate_manifest(manifest, tmp_path / "accepted")
