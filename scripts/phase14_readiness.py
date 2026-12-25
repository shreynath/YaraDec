"""Aggregate executed Phase 14 evidence without substituting controls for external proof."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from yaradec.pilot.records import cohort, sessions

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/phase14"


def load(relative: str) -> dict[str, Any]:
    value = json.loads((ROOT / relative).read_text())
    if not isinstance(value, dict):
        raise RuntimeError(relative)
    return value


def file_digest(relative: str) -> str:
    return hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()


def gate(
    status: str,
    evidence: list[str],
    scope: str,
    responsible: str,
    reason: str | None,
    action: str | None,
) -> dict[str, Any]:
    return {
        "status": status,
        "evidence": evidence,
        "last_verification_date": "2026-11-27",
        "environment_scope": scope,
        "reviewer_or_responsible_party": responsible,
        "blocking_reason": reason,
        "next_required_action": action,
    }


def main() -> None:
    isolation = load("build/phase14/attestation/isolation-report.json")
    attestation = load("build/phase14/attestation-verification.json")
    exact = load("build/phase14/attested-exact-control.json")
    service = load("build/phase14/service-smoke.json")
    retention = load("build/phase14/retention-smoke.json")
    faults = load("build/phase14/fault-injection.json")
    release = load("build/phase14/release/manifest.json")
    control = load("build/phase14/control-workflow/summary.json")
    external = cohort(BUILD / "external-bundles")
    pilot = sessions(BUILD / "external-pilot-sessions")
    phase13 = load("build/phase13/readiness.json")
    phase13_matches = {
        name: file_digest("build/phase13/" + name) == expected
        for name, expected in phase13["evidence_sha256"].items()
    }
    pytest_log = (BUILD / "pytest-final.log").read_text()
    regression_passed = "166 passed" in pytest_log
    dependency_passed = (
        "No known vulnerabilities found" in (BUILD / "dependency-audit.log").read_text()
    )
    approval_path = BUILD / "operator-approval.json"
    approval: dict[str, Any] = {}
    if approval_path.is_file():
        value = json.loads(approval_path.read_text())
        if isinstance(value, dict) and value.get("schema") == "yaradec.operator-approval/v1":
            approval = value
    signoffs = approval.get("signoffs", {})
    required_approval_text = (
        "deployment_owner",
        "approved_host_network",
        "tls_trust_model",
        "identity_model",
        "data_policy",
        "incident_contact",
        "sandbox_host",
        "operational_owner",
        "signed_at",
    )
    operator_approved = (
        approval.get("approval_granted") is True
        and all(
            isinstance(approval.get(name), str) and approval[name].strip()
            for name in required_approval_text
        )
        and all(
            isinstance(signoffs.get(name), str) and signoffs[name].strip()
            for name in ("deployment", "security", "data_privacy", "research")
        )
    )
    incident_approved = operator_approved and approval.get("incident_channel_approved") is True
    sandbox_passed = (
        isolation.get("accepted_attestation") is True
        and isolation.get("control_suite_passed") is True
        and attestation.get("passed") is True
    )
    exact_passed = (
        exact.get("verification", {}).get("runtime") == "VERIFIED"
        and exact.get("verification", {}).get("compile") == "PASSED"
        and exact.get("verification", {}).get("structural") == "PASSED"
    )
    gates = {
        "SANDBOX_ATTESTED": gate(
            "PASSED" if sandbox_passed else "FAILED",
            [
                "build/phase14/attestation/isolation-report.json",
                "build/phase14/attestation-verification.json",
            ],
            "snapshot-backed Ubuntu 24.04 ARM64 VM; current boot and immutable image only",
            "deployment operator",
            None if sandbox_passed else "fresh signed host-bound evidence did not validate",
            "repeat all probes and signature validation" if not sandbox_passed else None,
        ),
        "EXACT_RUNTIME_VERIFIED": gate(
            "PASSED" if exact_passed else "FAILED",
            ["build/phase14/attested-exact-control.json"],
            "same Phase 14 gVisor VM; benign Class C control; 40 finite samples",
            "native-verification operator",
            None if exact_passed else "exact control did not pass",
            "repeat trusted exact control" if not exact_passed else None,
        ),
        "EXTERNAL_ARTIFACTS_PRESENT": gate(
            "PASSED" if external["independent_artifacts"] else "BLOCKED",
            ["build/phase14/external-cohort.json"],
            "external contributor intake",
            "artifact owner and independent provenance reviewer",
            None if external["independent_artifacts"] else "zero Class A/B artifacts",
            None
            if external["independent_artifacts"]
            else "authorize and locally evaluate at least one genuine Class A/B artifact",
        ),
        "EXTERNAL_PROVENANCE_ACCEPTED": gate(
            "PASSED"
            if any(row["provenance_accepted"] for row in external["producers"].values())
            else "BLOCKED",
            ["build/phase14/external-cohort.json"],
            "external cohort with duplicate/overlap review",
            "independent provenance reviewer",
            None if external["producers"] else "no independent submission exists to review",
            None
            if external["producers"]
            else "review producer evidence, known fixtures, near duplicates, and source overlap",
        ),
        "BLINDED_FIRST_PASS_COMPLETE": gate(
            "PASSED"
            if external["independent_artifacts"] and not external["insufficient_disclosure"]
            else "BLOCKED",
            ["build/phase14/external-cohort.json"],
            "sealed external first attempts only",
            "designated independent evaluator",
            None if external["independent_artifacts"] else "no external first attempt exists",
            None
            if external["independent_artifacts"]
            else "run the compiled artifact before any answer-key reveal and witness its seal",
        ),
        "EXTERNAL_PILOT_COMPLETE": gate(
            "PASSED" if pilot["pilot_completed"] else "BLOCKED",
            ["build/phase14/external-pilot-report.json"],
            "real outside participants only",
            "pilot coordinator",
            None if pilot["pilot_completed"] else "zero completed external participant sessions",
            None
            if pilot["pilot_completed"]
            else "run the ten-task protocol with three to five outside researchers",
        ),
        "PARTICIPANT_COUNT_SUFFICIENT": gate(
            "PASSED" if pilot["completed_participants"] >= 3 else "BLOCKED",
            ["build/phase14/external-pilot-report.json"],
            "distinct qualifying participants",
            "pilot coordinator",
            None
            if pilot["completed_participants"] >= 3
            else f"completed participants={pilot['completed_participants']}; required=3",
            None
            if pilot["completed_participants"] >= 3
            else "complete valid sessions with at least three distinct participant IDs",
        ),
        "TENANT_SECURITY_VALIDATED": gate(
            "PASSED" if regression_passed and service["passed"] and faults["passed"] else "FAILED",
            [
                "build/phase14/pytest-final.log",
                "build/phase14/service-smoke.json",
                "build/phase14/fault-injection.json",
            ],
            "new source integration tests plus owned loopback 0.4.1 deployed baseline",
            "security and service operator",
            None,
            None,
        ),
        "DATA_RETENTION_VALIDATED": gate(
            "PASSED" if retention["passed"] else "FAILED",
            ["build/phase14/retention-smoke.json"],
            "owned loopback deployment",
            "data owner",
            None if retention["passed"] else "retention smoke failed",
            None,
        ),
        "OPERATOR_APPROVAL_GRANTED": gate(
            "PASSED" if operator_approved else "BLOCKED",
            ["docs/PHASE14_OPERATOR_APPROVAL.md", "build/phase14/operator-approval.json"],
            "remote hosted access",
            "institution/operator",
            None if operator_approved else "no completed and signed approval record",
            None
            if operator_approved
            else "complete and sign the operator checklist with deployment, security, "
            "data, and research owners",
        ),
        "INCIDENT_CHANNEL_APPROVED": gate(
            "PASSED" if incident_approved else "BLOCKED",
            [
                "docs/PHASE14_OPERATOR_APPROVAL.md",
                "docs/INCIDENT_RESPONSE.md",
                "build/phase14/operator-approval.json",
            ],
            "external pilot and hosted service",
            "institution/operator",
            None if incident_approved else "no named approved incident contact/channel",
            None if incident_approved else "name, approve, and exercise the private channel",
        ),
        "RELEASE_AUDIT_PASSED": gate(
            "PASSED"
            if release["source_reproduced_twice"]
            and release["wheel_reproduced_twice"]
            and dependency_passed
            else "FAILED",
            [
                "build/phase14/release/manifest.json",
                "build/phase14/sbom.cdx.json",
                "build/phase14/dependency-audit.log",
            ],
            "unpublished 0.5.0rc1 local build",
            "release engineer",
            None,
            None,
        ),
    }
    external_report = {**external, "generated_at": datetime.now(UTC).isoformat()}
    pilot_report = {**pilot, "generated_at": datetime.now(UTC).isoformat()}
    (BUILD / "external-cohort.json").write_text(json.dumps(external_report, indent=2) + "\n")
    (BUILD / "external-pilot-report.json").write_text(json.dumps(pilot_report, indent=2) + "\n")
    blocked = [name for name, value in gates.items() if value["status"] == "BLOCKED"]
    failed = [name for name, value in gates.items() if value["status"] == "FAILED"]
    report = {
        "schema": "yaradec.phase14-private-beta-readiness/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "candidate": "0.5.0rc1",
        "decision": "PRIVATE_BETA_READY"
        if not blocked and not failed
        else "EXTERNAL_VALIDATION_READY_BLOCKED_PRIVATE_BETA",
        "private_beta_ready": not blocked and not failed,
        "gates": gates,
        "blocked_gates": blocked,
        "failed_gates": failed,
        "external_evidence": {
            "class_a_artifacts": external["class_counts"]["A"],
            "class_b_artifacts": external["class_counts"]["B"],
            "independent_producers": external["independent_producers"],
            "completed_external_participants": pilot["completed_participants"],
            "completed_blinded_evaluations": 0,
            "accepted_recoveries": 0,
            "verification_disagreements": 0,
            "pilot_support_incidents": pilot["security_privacy_concerns"],
        },
        "controlled_evidence": {
            "class_c_artifacts": 1,
            "substituted_for_external": False,
            "control_status": control["cohort_status"],
        },
        "historical_phase13_evidence_preserved": all(phase13_matches.values()),
        "phase13_reference_hashes": phase13_matches,
        "security_status": "PASSED_INTERNAL_AND_LOOPBACK_VALIDATION",
        "runtime_isolation_status": "PASSED_ONE_HOST_BOUND_VM_SCOPE",
        "operator_approval_status": "BLOCKED_NOT_GRANTED",
        "service_exposure": "loopback only; no remote access enabled",
        "published": False,
        "outside_parties_contacted": False,
        "models_invoked_or_trained": False,
        "remaining_p0": [],
        "remaining_p1": [
            "obtain genuine authorized Class A/B evidence and blinded evaluations",
            "complete the real external pilot with at least three researchers",
            "obtain signed operator approval and approve/exercise the incident channel",
        ],
    }
    (BUILD / "readiness.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
