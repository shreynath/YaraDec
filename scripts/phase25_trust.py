"""Verify archived signatures and reject expired authority without renewing or altering trust."""

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

from yaradec.verification.attestation import AttestationError
from yaradec.verification.trust import trusted_attestation

OUT = Path("build/phase25/security")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    records = []
    public = Path("build/phase22/sandbox/final/attestation-signing-public.pem")
    shutil.copyfile(public, OUT / public.name)
    for label, folder, trustpath in [
        (
            "4.5.2",
            "build/phase22/sandbox/final/signed-final-4.5.2",
            "build/phase22/sandbox/final/validation-trust-final.json",
        ),
        (
            "4.5.8",
            "build/phase22/sandbox/final/signed-final-4.5.8",
            "build/phase22/sandbox/final/validation-trust-final.json",
        ),
        (
            "module-probe",
            "build/phase23/imports/signed-probe",
            "build/phase22/sandbox/final/validation-trust-final.json",
        ),
        (
            "4.2.0",
            "build/phase23/legacy/signed-runtime",
            "build/phase23/legacy/validation-trust-420.json",
        ),
    ]:
        directory = Path(folder)
        raw = json.loads((directory / "attestation.json").read_text())
        trust = OUT / (label + "-trust.json")
        shutil.copyfile(trustpath, trust)
        kwargs = {
            "expected_image": raw["image_digest"],
            "expected_policy": raw["security_policy_digest"],
            "runtime_version": raw["runtime_version"],
            "host_architecture": raw["host_architecture"],
            "host_kernel": raw["host_kernel"],
        }
        # Replay is explicitly historical, never authorization for this host or current time.
        recorded = datetime.fromisoformat(raw["last_successful_verification"])
        verified = trusted_attestation(
            directory / "attestation.json",
            directory / "attestation.sig",
            trust,
            raw["execution_binding"],
            now=recorded,
            **kwargs,
        )
        assert verified.accepted
        try:
            trusted_attestation(
                directory / "attestation.json",
                directory / "attestation.sig",
                trust,
                raw["execution_binding"],
                now=datetime.now(UTC),
                **kwargs,
            )
        except AttestationError as exc:
            status = str(exc)
        else:
            raise AssertionError("expired signing authority accepted")
        records.append(
            {
                "image": label,
                "historical_signature_replay": "PASS",
                "current_authorization": "REJECTED",
                "reason": status,
                "expiry": raw["expires_at"],
            }
        )
    (OUT / "trust-status.json").write_text(
        json.dumps(
            {
                "checked_at": datetime.now(UTC).isoformat(),
                "records": records,
                "native_execution": "BLOCKED",
                "vm_endpoint": "UNAVAILABLE",
                "trust_policy_changed": False,
                "new_isolation_probes": "NOT_RUN; no authorized runtime available",
            },
            indent=2,
        )
        + "\n"
    )
    print(records)


if __name__ == "__main__":
    main()
