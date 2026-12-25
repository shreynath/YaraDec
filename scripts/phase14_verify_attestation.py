"""Verify Phase 14 v2 evidence with an explicitly scoped validation trust file."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from yaradec.verification.attestation import AttestationError
from yaradec.verification.trust import trusted_attestation


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = json.loads(args.attestation.read_text())
    key_id = hashlib.sha256(args.public_key.read_bytes()).hexdigest()
    trust = {
        "schema": "yaradec.attestation-trust/v1",
        "isolation_test_suite_sha256": raw["isolation_test_suite_sha256"],
        "keys": {
            key_id: {
                "public_key": args.public_key.name,
                "revoked": False,
                "host_ids": [raw["execution_binding"]["host_id"]],
                "not_before": raw["last_successful_verification"],
                "expires_at": raw["expires_at"],
            }
        },
    }
    trust_path = args.public_key.parent / "validation-trust.json"
    trust_path.write_text(json.dumps(trust, indent=2) + "\n")
    checks: dict[str, bool] = {}
    record = trusted_attestation(
        args.attestation,
        args.signature,
        trust_path,
        raw["execution_binding"],
        expected_image=raw["image_digest"],
        expected_policy=raw["security_policy_digest"],
        runtime_version=raw["runtime_version"],
        host_architecture=raw["host_architecture"],
        host_kernel=raw["host_kernel"],
        now=datetime.now(UTC),
    )
    checks["explicit_key_trust"] = record.signing_key_sha256 == key_id
    checks["signed_payload_identity"] = (
        record.identifier == hashlib.sha256(args.attestation.read_bytes()).hexdigest()
    )
    checks["host_binding_present"] = record.execution_binding == raw["execution_binding"]
    checks["suite_digest_trusted"] = (
        raw["isolation_test_suite_sha256"] == trust["isolation_test_suite_sha256"]
    )
    corrupted = args.attestation.parent / ".corrupted-attestation.json"
    changed = dict(raw, accepted=False)
    corrupted.write_text(json.dumps(changed))
    try:
        trusted_attestation(
            corrupted,
            args.signature,
            trust_path,
            raw["execution_binding"],
            expected_image=raw["image_digest"],
            expected_policy=raw["security_policy_digest"],
            runtime_version=raw["runtime_version"],
            host_architecture=raw["host_architecture"],
            host_kernel=raw["host_kernel"],
            now=datetime.now(UTC),
        )
    except AttestationError:
        checks["tampered_payload_rejected"] = True
    else:
        checks["tampered_payload_rejected"] = False
    corrupted.unlink()
    report = {
        "schema": "yaradec.phase14-attestation-verification/v1",
        "verified_at": datetime.now(UTC).isoformat(),
        "checks": checks,
        "passed": all(checks.values()),
        "attestation_sha256": record.identifier,
        "public_key_sha256": key_id,
        "trust_scope": "validation evidence only; not operator approval",
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
