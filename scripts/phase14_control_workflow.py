"""Exercise the complete local workflow with the explicit Class C demonstration artifact."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from yaradec.pilot.records import cohort
from yaradec.pilot.workflow import evaluate, exclusive, export_bundle, validate_bundle

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    output = ROOT / "build/phase14/control-workflow"
    output.mkdir(parents=True, exist_ok=False)
    fixture = ROOT / "tests/fixtures/production_namespaced.yarc"
    input_sha256 = hashlib.sha256(fixture.read_bytes()).hexdigest()
    provenance = {
        "schema": "yaradec.provenance/v3",
        "artifact_sha256": input_sha256,
        "participant_id": "internal-control",
        "producer_identifier": "yaradec",
        "provenance_class": "C",
        "acquisition_date": "2026-11-27",
        "claimed_yara_version": "4.5.8",
        "build_platform": "project test fixture",
        "compilation_method": "pinned exact compiler during project development",
        "permission_to_analyze": True,
        "permission_to_retain": False,
        "permission_to_disclose_results": True,
        "permission_to_redistribute": True,
        "retain_recovered_source": False,
        "source_ground_truth_available": False,
        "ground_truth_commitment": None,
        "confidentiality_restrictions": "none; benign project-authored control",
        "provenance_evidence_type": "internal-control",
        "authorization_reference": "project-owned test fixture",
        "known_fixture_reuse": True,
        "overlap_review": "internal-control",
        "submission_timestamp": datetime.now(UTC).isoformat(),
    }
    provenance_path = output / "provenance.json"
    provenance_path.write_text(json.dumps(provenance, indent=2) + "\n")
    attempt = evaluate(fixture, provenance_path, output / "ledger", exact=True)
    consent = {
        "schema": "yaradec.export-consent/v1",
        "permission_to_share": True,
        "permitted_fields": [
            "tool",
            "input_sha256",
            "provenance_class",
            "producer_identifier",
            "participant_id",
            "format",
            "recovery",
            "verification",
            "metrics",
            "source_sha256",
            "errors",
            "sealed_at",
            "provenance",
        ],
    }
    consent_path = output / "consent.json"
    consent_path.write_text(json.dumps(consent, indent=2) + "\n")
    bundles = output / "bundles"
    bundles.mkdir()
    bundle = export_bundle(attempt, consent_path, bundles / "class-c-control.json")
    validate_bundle(bundle)
    report = cohort(bundles)
    exclusive(output / "cohort.json", report)
    summary = {
        "schema": "yaradec.phase14-control-workflow/v1",
        "class_c_accepted": report["class_counts"]["C"] == 1,
        "independent_artifacts": report["independent_artifacts"],
        "external_artifacts_substituted": False,
        "cohort_status": report["status"],
        "attempt": attempt.relative_to(ROOT).as_posix(),
        "bundle": (bundles / "class-c-control.json").relative_to(ROOT).as_posix(),
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
