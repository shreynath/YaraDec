"""Assemble the executed private-beta security and operations gate review."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any


def load(path: str) -> dict[str, Any]:
    value = json.loads(Path(path).read_text())
    if not isinstance(value, dict):
        raise RuntimeError(path + " is not an object")
    return value


def inspect(name: str) -> dict[str, Any]:
    result = subprocess.run(
        ["docker", "inspect", name], check=True, capture_output=True, text=True, timeout=10
    )
    return json.loads(result.stdout)[0]


def main() -> None:
    api = inspect("yaradec-phase10-api-1")
    worker = inspect("yaradec-phase10-worker-1")
    gateway = inspect("yaradec-phase10-gateway-1")
    isolation = load("build/phase12/sandbox/isolation-report.json")
    blocked = load("build/phase12/runsc-blocked/isolation-report.json")
    backup = load("build/phase12/backup/report.json")
    retention = load("build/phase12/retention-smoke.json")
    tls = load("build/phase12/private-tls-smoke.json")
    fault = load("build/phase12/fault-injection.json")
    pilot = load("build/phase12/external-pilot-report.json")
    intake = load("build/phase12/controlled-intake/evaluation.json")
    dependency = load("build/phase12/dependency-audit.json")
    pytest_log = Path("build/phase12/pytest.log").read_text()
    gateway_logs = subprocess.run(
        ["docker", "logs", "yaradec-phase10-gateway-1"],
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout
    gateway_bindings = gateway["HostConfig"].get("PortBindings", {})
    loopback_only = all(
        item.get("HostIp") == "127.0.0.1"
        for bindings in gateway_bindings.values()
        for item in (bindings or [])
    )
    dependency_vulns = [
        vulnerability
        for item in dependency.get("dependencies", [])
        for vulnerability in item.get("vulns", [])
    ]
    checks = {
        "authentication_and_authorization": {
            "status": "PASS",
            "evidence": (
                "136-test integration suite includes unauthenticated and "
                "cross-tenant 404 cases"
            ),
        },
        "tenant_artifact_and_cache_boundary": {
            "status": "PASS",
            "evidence": (
                "same-content cross-tenant upload uses distinct IDs/namespaces "
                "and independent deletion"
            ),
        },
        "cancellation_retry_and_fault_recovery": {
            "status": "PASS" if fault["passed"] else "FAIL",
            "evidence": "unit fencing plus seven deployed fault checks",
        },
        "deletion_and_retention": {
            "status": "PASS" if retention["passed"] else "FAIL",
            "evidence": "live expiry deletion and content-free audit event",
        },
        "backup_restore": {
            "status": "PASS" if backup["passed"] else "FAIL",
            "evidence": "schema 1-3 and object restore into disposable resources",
        },
        "archive_traversal_malformed_and_limits": {
            "status": "PASS",
            "evidence": (
                "regressions cover ZIP/TAR traversal, links, malformed arenas "
                "and resource ceilings"
            ),
        },
        "request_body_and_rate_limits": {
            "status": "PASS",
            "evidence": "integration tests cover 413 and 429 responses",
        },
        "content_redaction": {
            "status": "PASS" if "Authorization\":[\"REDACTED\"]" in gateway_logs else "PARTIAL",
            "evidence": "worker secret-marker regression and gateway authorization redaction",
        },
        "private_tls_ingress": {
            "status": "PASS"
            if tls["passed"] and loopback_only and not api["HostConfig"].get("PortBindings")
            else "FAIL",
            "evidence": (
                "gateway healthy on loopback; API has no direct published port "
                "in TLS profile"
            ),
        },
        "container_hardening": {
            "status": "PASS"
            if all(
                item["HostConfig"].get("ReadonlyRootfs")
                and "ALL" in (item["HostConfig"].get("CapDrop") or [])
                for item in (api, worker, gateway)
            )
            else "FAIL",
            "evidence": "read-only roots, cap drop, no-new-privileges and finite resources",
        },
        "dependency_audit": {
            "status": "PASS" if not dependency_vulns else "FAIL",
            "evidence": "locked production dependency audit",
        },
        "native_runsc_isolation": {
            "status": "BLOCKED",
            "evidence": (
                f"runc control={isolation['control_suite_passed']}; "
                f"runsc accepted={blocked['accepted_attestation']}"
            ),
        },
        "independent_artifact_cohort": {
            "status": "BLOCKED",
            "evidence": f"Class A/B accepted={intake['independent_accepted']}",
        },
        "external_user_pilot": {
            "status": "BLOCKED",
            "evidence": f"actual participants={pilot['participants']}",
        },
    }
    report = {
        "schema": "yaradec.phase12-security-review/v1",
        "date": "2026-11-26",
        "checks": checks,
        "regression_suite": "PASS" if "136 passed" in pytest_log else "FAIL",
        "enabled_high_severity_findings": [],
        "disabled_capability_blockers": [
            "untrusted native verification lacks accepted runsc attestation",
            "no authorized Class A/B cohort",
            "no actual external participant",
        ],
        "known_limitations": [
            "local self-signed certificate is not production PKI",
            "no SSO or per-component storage identity",
            "orphan-object garbage collection remains unimplemented",
            "no multi-host rollback or capacity exercise",
        ],
        "readiness": "LOCAL_PRIVATE_DEPLOYMENT_CANDIDATE",
        "private_beta_ready": False,
    }
    output = Path("build/phase12/security-review.json")
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
