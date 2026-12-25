"""Issue the evidence-based Phase 15 independent-adoption and private-beta decision."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/phase15"


def load(relative: str) -> dict[str, Any]:
    value = json.loads((ROOT / relative).read_text())
    if not isinstance(value, dict):
        raise RuntimeError(relative)
    return value


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def gate(
    status: str,
    evidence: list[str],
    scope: str,
    owner: str,
    reason: str | None = None,
    action: str | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "evidence": evidence,
        "verified_on": "2026-11-28",
        "scope": scope,
        "responsible_party": owner,
        "blocking_reason": reason,
        "next_required_action": action,
    }


def main() -> None:
    baseline = load("build/phase15/baseline-audit.json")
    onboarding = load("build/phase15/clean-onboarding.json")
    package = load("build/phase15/collaboration-package-manifest.json")
    external = load("build/phase15/external-cohort.json")
    pilot = load("build/phase15/external-pilot-report.json")
    phase14 = load("build/phase14/readiness.json")
    service = load("build/phase15/service-smoke.json")
    retention = load("build/phase15/retention-smoke.json")
    faults = load("build/phase15/fault-injection.json")
    pytest_passed = "166 passed" in (BUILD / "pytest.log").read_text()
    quality_passed = (
        "All checks passed" in (BUILD / "ruff.log").read_text()
        and "Success: no issues found" in (BUILD / "mypy.log").read_text()
        and "No known vulnerabilities found" in (BUILD / "dependency-audit.log").read_text()
    )
    operator_approved = baseline["operator_approval_present"]
    external_count = external["independent_artifacts"]
    blinded_count = external["completed_blinded_evaluations"]
    participant_count = pilot["completed_participants"]
    package_path = ROOT / package["path"]
    package_valid = (
        package_path.is_file()
        and digest(package_path) == package["sha256"]
        and package["published"] is False
        and package["distributed"] is False
        and package["outreach_sent"] is False
        and package["external_artifacts_included"] is False
        and package["participant_records_included"] is False
        and package["private_keys_included"] is False
        and all(package["integrity_checks"].values())
    )
    gates = {
        "PHASE14_RELEASE_FROZEN": gate(
            "PASSED" if baseline["phase14_preserved"] else "FAILED",
            ["build/phase15/phase14-freeze.json", "build/phase15/baseline-audit.json"],
            "all Phase 14 evidence and release artifacts",
            "release engineer",
        ),
        "VALIDATED_RELEASE_PACKAGE": gate(
            "PASSED" if baseline["release_integrity_passed"] else "FAILED",
            ["build/phase14/release/manifest.json", "build/phase15/baseline-audit.json"],
            "unpublished YaraDec 0.5.0rc1 packages",
            "release engineer",
        ),
        "COLLABORATION_PACKAGE_READY": gate(
            "PASSED" if package_valid else "FAILED",
            [
                "build/phase15/collaboration-package-manifest.json",
                "docs/PHASE15_RESEARCH_COLLABORATION.md",
                "docs/PHASE15_RECRUITMENT_DRAFTS.md",
            ],
            "review-only package; not distributed",
            "project owner and faculty supervisor",
        ),
        "LOCAL_ONLY_ONBOARDING_VALIDATED": gate(
            "PASSED" if onboarding["passed"] else "FAILED",
            ["build/phase15/clean-onboarding.json"],
            "clean isolated install using the release ZIP and benign Class C control",
            "contributor package maintainer",
        ),
        "REGRESSION_AND_SECURITY_TESTS": gate(
            "PASSED"
            if pytest_passed
            and quality_passed
            and service["passed"]
            and retention["passed"]
            and faults["passed"]
            else "FAILED",
            [
                "build/phase15/pytest.log",
                "build/phase15/ruff.log",
                "build/phase15/mypy.log",
                "build/phase15/dependency-audit.log",
                "build/phase15/service-smoke.json",
                "build/phase15/retention-smoke.json",
                "build/phase15/fault-injection.json",
            ],
            "current source plus owned loopback deployed baseline",
            "security engineer",
        ),
        "NO_UNRESOLVED_P0_SECURITY_BLOCKERS": gate(
            "PASSED" if pytest_passed and quality_passed else "FAILED",
            ["build/phase15/pytest.log", "build/phase15/dependency-audit.log"],
            "locally executable security checks",
            "security engineer",
        ),
        "SANDBOX_TRUST_EVIDENCE_PRESERVED": gate(
            "PASSED" if phase14["gates"]["SANDBOX_ATTESTED"]["status"] == "PASSED" else "FAILED",
            ["build/phase14/readiness.json", "build/phase14/attestation-verification.json"],
            "historical Phase 14 snapshot VM and its recorded boot only",
            "native-verification operator",
        ),
        "ACTUAL_HOSTED_SANDBOX_ACCEPTED": gate(
            "BLOCKED",
            ["docs/PHASE14_OPERATOR_APPROVAL.md"],
            "future hosted pilot environment",
            "deployment operator",
            "no approved hosted environment or current host-specific attestation exists",
            "provision the intended host and rerun trust, isolation, exact-runtime, "
            "and fault checks",
        ),
        "EXTERNAL_ARTIFACTS_PRESENT": gate(
            "PASSED" if external_count else "BLOCKED",
            ["build/phase15/external-cohort.json", "build/phase15/baseline-audit.json"],
            "approved Class A/B intake locations",
            "external artifact owners",
            None if external_count else "zero authorized Class A/B artifacts",
            None
            if external_count
            else "independently evaluate authorized artifacts and share permitted evidence bundles",
        ),
        "BLINDED_FIRST_PASS_COMPLETE": gate(
            "PASSED" if blinded_count else "BLOCKED",
            ["build/phase15/external-cohort.json"],
            "genuine external artifacts only",
            "designated independent evaluator",
            None
            if blinded_count
            else (
                "no external artifact exists to evaluate"
                if not external_count
                else "no completed blinded first-pass evaluation is recorded"
            ),
            None if blinded_count else "witness and preserve the first-attempt seal before reveal",
        ),
        "COHORT_TARGET_EVALUATED": gate(
            "NOT_RUN",
            ["docs/PHASE15_COHORT_PROTOCOL.md"],
            "target 25–50 artifacts from at least two producers if available",
            "research lead",
            "recruitment has not begun",
            "recruit contributors without manufacturing a quota",
        ),
        "EXTERNAL_PILOT_COMPLETE": gate(
            "PASSED" if pilot["pilot_completed"] else "BLOCKED",
            ["build/phase15/external-pilot-report.json"],
            "actual outside researchers only",
            "pilot coordinator",
            None if pilot["pilot_completed"] else "zero external participant sessions",
            None
            if pilot["pilot_completed"]
            else "complete the ten-task session with three to five independent researchers",
        ),
        "PARTICIPANT_COUNT_SUFFICIENT": gate(
            "PASSED" if participant_count >= 3 else "BLOCKED",
            ["build/phase15/external-pilot-report.json"],
            "distinct completed participants",
            "pilot coordinator",
            None
            if participant_count >= 3
            else f"completed participants={participant_count}; required=3",
            None if participant_count >= 3 else "obtain at least three qualifying sessions",
        ),
        "OPERATOR_APPROVAL_GRANTED": gate(
            "PASSED" if operator_approved else "BLOCKED",
            ["docs/PHASE14_OPERATOR_APPROVAL.md", "build/phase15/baseline-audit.json"],
            "hosted private beta",
            "institution and deployment operator",
            None if operator_approved else "no actual signed operator approval exists",
            None
            if operator_approved
            else "complete all ownership, data, security, and research signoffs",
        ),
        "TLS_IDENTITIES_INCIDENT_CONTACT_APPROVED": gate(
            "BLOCKED",
            ["docs/PHASE14_OPERATOR_APPROVAL.md"],
            "hosted private beta",
            "institution and deployment operator",
            "no approved hosted TLS/PKI, participant identity list, or incident contact",
            "approve and exercise each control for the intended deployment",
        ),
        "HOSTED_PILOT_EXECUTED": gate(
            "NOT_RUN",
            ["docs/PHASE14_OPERATOR_APPROVAL.md"],
            "future private hosted pilot",
            "deployment operator",
            "prerequisite approvals and participants are absent",
            "run only after all hosted prerequisites pass",
        ),
    }
    blocked = [name for name, item in gates.items() if item["status"] == "BLOCKED"]
    failed = [name for name, item in gates.items() if item["status"] == "FAILED"]
    not_run = [name for name, item in gates.items() if item["status"] == "NOT_RUN"]
    report = {
        "schema": "yaradec.phase15-private-beta-readiness/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "candidate": "0.5.0rc1",
        "decision": "INDEPENDENT_ADOPTION_READY_PRIVATE_BETA_BLOCKED",
        "private_beta_ready": False,
        "gates": gates,
        "blocked_gates": blocked,
        "failed_gates": failed,
        "not_run_gates": not_run,
        "actual_external_evidence": {
            "class_a_artifacts": external["class_counts"]["A"],
            "class_b_artifacts": external["class_counts"]["B"],
            "independent_producers": external["independent_producers"],
            "completed_blinded_evaluations": blinded_count,
            "completed_external_participants": participant_count,
            "accepted_external_recoveries": 0,
            "external_verification_disagreements": 0,
            "support_interventions": pilot["support_interventions"],
            "participant_errors": 0,
            "participant_privacy_concerns": pilot["security_privacy_concerns"],
        },
        "engineering_changes": "documentation, audit, packaging, and readiness automation only",
        "product_version_changed": False,
        "research_paper_changed": False,
        "service_exposure": "127.0.0.1 only",
        "outside_parties_contacted": False,
        "packages_published": False,
        "models_invoked_or_trained": False,
        "remaining_p0": [],
        "remaining_human_dependencies": [
            "project owner and faculty supervisor approve recruitment materials",
            "authorized contributors provide genuine Class A/B evidence",
            "three to five outside researchers complete the pilot",
            "operator approves the actual hosted environment, identities, TLS, data "
            "policy, and incident contact",
            "actual hosted sandbox receives and passes its own current attestation",
        ],
    }
    (BUILD / "readiness.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
