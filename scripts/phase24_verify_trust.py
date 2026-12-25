"""Read-only checks of current boot, four images, and deliberate stale identities."""

import json
import platform
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from yaradec.production.models import Policy
from yaradec.verification.attestation import AttestationError, policy_digest
from yaradec.verification.sandbox import sandbox_policy
from yaradec.verification.trust import host_binding, trusted_attestation

ROOT = Path("/home/yaradec")


def main():
    binding = host_binding()
    runtime = subprocess.check_output(["runsc", "--version"], text=True).strip()
    rows = []
    cases = [
        (
            "4.5.2",
            ROOT / "phase22/signed-final-4.5.2",
            ROOT / "phase22/validation-trust-final.json",
        ),
        (
            "4.5.8",
            ROOT / "phase22/signed-final-4.5.8",
            ROOT / "phase22/validation-trust-final.json",
        ),
        (
            "4.5.2-module-probe",
            ROOT / "phase23/imports/signed-probe",
            ROOT / "phase23/validation-trust.json",
        ),
        (
            "4.2.0",
            ROOT / "phase23/legacy/signed-runtime",
            ROOT / "phase23/validation-trust-420.json",
        ),
    ]
    for label, directory, trust in cases:
        raw = json.loads((directory / "attestation.json").read_text())
        image = raw["image_digest"]
        assert (
            subprocess.check_output(
                ["docker", "image", "inspect", image, "--format", "{{.Id}}"], text=True
            ).strip()
            == image
        )
        kwargs = {
            "expected_image": image,
            "expected_policy": policy_digest(sandbox_policy(Policy())),
            "runtime_version": runtime,
            "host_architecture": platform.machine(),
            "host_kernel": platform.release(),
        }

        def verify(identity, extra):
            return trusted_attestation(
                directory / "attestation.json",
                directory / "attestation.sig",
                trust,
                identity,
                **{**kwargs, **extra},
            )

        accepted = verify(binding, {})
        checks = {}
        for name, identity, extra in [
            ("wrong_boot", {**binding, "host_id": "0" * 64}, {}),
            ("wrong_runtime", {**binding, "runtime_sha256": "0" * 64}, {}),
            ("wrong_image", binding, {"expected_image": "sha256:" + "0" * 64}),
            (
                "expired",
                binding,
                {"now": datetime.fromisoformat(raw["expires_at"]) + timedelta(seconds=1)},
            ),
        ]:
            try:
                verify(identity, extra)
            except AttestationError as exc:
                checks[name] = str(exc)
            else:
                raise AssertionError("accepted " + name)
        rows.append(
            {
                "label": label,
                "image": image,
                "accepted": accepted.accepted,
                "expiry": raw["expires_at"],
                "probes": raw["isolation_tests"],
                "negative_checks": checks,
            }
        )
    old = ROOT / "phase19"
    try:
        raw = json.loads((old / "attestation.json").read_text())
        trusted_attestation(
            old / "attestation.json",
            old / "attestation.sig",
            old / "validation-trust.json",
            binding,
            expected_image=raw["image_digest"],
            expected_policy=policy_digest(sandbox_policy(Policy())),
            runtime_version=runtime,
            host_architecture=platform.machine(),
            host_kernel=platform.release(),
        )
    except AttestationError as exc:
        historical = str(exc)
    else:
        raise AssertionError("stale historical binding accepted")
    out = ROOT / "phase24/security"
    out.mkdir(parents=True, exist_ok=True)
    (out / "current-trust.json").write_text(
        json.dumps(
            {
                "verified_at": datetime.now(UTC).isoformat(),
                "binding": binding,
                "images": rows,
                "historical_rejection": historical,
                "private_key_exported": False,
            },
            indent=2,
        )
        + "\n"
    )
    print([(r["label"], r["accepted"]) for r in rows])


if __name__ == "__main__":
    main()
