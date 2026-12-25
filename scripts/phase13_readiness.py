"""Aggregate executed Phase 13 evidence into the private-beta gate decision."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PHASE13 = ROOT / "build/phase13"


def load(relative: str) -> dict[str, Any]:
    value = json.loads((PHASE13 / relative).read_text())
    if not isinstance(value, dict):
        raise RuntimeError(relative)
    return value


def digest(relative: str) -> str:
    return hashlib.sha256((PHASE13 / relative).read_bytes()).hexdigest()


def main() -> None:
    isolation = load("runsc-isolation-report-accepted.json")
    protocol = load("attested-protocol.json")
    pilot = load("external-pilot-report.json")
    service = load("service-smoke.json")
    retention = load("retention-smoke.json")
    faults = load("fault-injection.json")
    preservation = load("phase12-preservation-check.json")
    release = load("release/manifest.json")
    packages = load("packages/manifest.json")
    dependency = load("dependency-audit.json")
    vulnerabilities = sum(
        len(item.get("vulns", [])) for item in dependency.get("dependencies", [])
    )
    isolation_passed = isolation.get("accepted_attestation") is True and all(
        item.get("status") == "PASS" for item in isolation.get("tests", {}).values()
    )
    external_artifacts = int(packages.get("external_artifacts_received", 0))
    participants = int(pilot.get("participants", 0))
    gates = {
        "supported_linux_runsc_deployment": {
            "status": "PASS" if isolation_passed else "FAIL",
            "evidence": "runsc-isolation-report-accepted.json",
        },
        "successful_isolation_probes": {
            "status": "PASS" if isolation_passed else "FAIL",
            "passed": sum(
                item.get("status") == "PASS" for item in isolation.get("tests", {}).values()
            ),
            "required": 12,
        },
        "version_matched_native_verification": {
            "status": "PASS" if protocol.get("passed") else "FAIL",
            "evidence": "attested-protocol.json",
        },
        "independently_sourced_authorized_artifacts": {
            "status": "PASS" if external_artifacts > 0 else "BLOCKED",
            "count": external_artifacts,
            "required_action": (
                "authorized external producer supplies or locally processes "
                "Class A/B artifacts"
            ),
        },
        "actual_external_participants": {
            "status": "PASS" if pilot.get("pilot_completed") else "BLOCKED",
            "count": participants,
            "required_action": (
                "three to five authorized outside researchers execute the seven pilot tasks"
            ),
        },
        "operational_reliability_and_access_controls": {
            "status": (
                "PASS"
                if service.get("passed") and retention.get("passed") and faults.get("passed")
                else "FAIL"
            ),
            "service_checks": service.get("checks"),
            "retention_checks": retention.get("checks"),
            "fault_checks": faults.get("checks"),
        },
        "reproducible_release_build": {
            "status": (
                "PASS"
                if release.get("source_reproduced_twice")
                and release.get("wheel_reproduced_twice")
                else "FAIL"
            ),
            "version": release.get("version"),
        },
        "release_blocking_security_findings": {
            "status": "PASS" if vulnerabilities == 0 else "FAIL",
            "known_dependency_vulnerabilities": vulnerabilities,
            "unresolved_findings": [],
        },
        "historical_evidence_preserved": {
            "status": "PASS" if preservation.get("passed") else "FAIL",
            "files": preservation.get("checked_files"),
            "bytes": preservation.get("checked_bytes"),
        },
    }
    blocked = [name for name, gate in gates.items() if gate["status"] == "BLOCKED"]
    failed = [name for name, gate in gates.items() if gate["status"] == "FAIL"]
    report = {
        "schema": "yaradec.phase13-private-beta-readiness/v1",
        "date": "2026-11-26",
        "candidate": "0.4.1",
        "decision": "READY" if not blocked and not failed else "BLOCKED",
        "gates": gates,
        "blocked_gates": blocked,
        "failed_gates": failed,
        "evidence_sha256": {
            name: digest(name)
            for name in (
                "runsc-isolation-report-accepted.json",
                "sandbox-attestation-accepted.json",
                "sandbox-attestation.sig",
                "attested-protocol.json",
                "pytest.log",
                "service-smoke.json",
                "retention-smoke.json",
                "fault-injection.json",
                "release/manifest.json",
                "packages/manifest.json",
            )
        },
        "service_exposure": "private loopback only",
        "native_verification_on_local_service": "ISOLATION_UNAVAILABLE",
        "published": False,
        "outside_parties_contacted": False,
    }
    output = PHASE13 / "readiness.json"
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
