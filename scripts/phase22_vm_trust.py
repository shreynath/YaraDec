"""Provision a new evidence-local trust record for the explicitly authorized VM boot.

Run only on the existing project VM. No private key reads, exports or trust weakening.
"""

import hashlib
import json
import platform
import shutil
import subprocess
from pathlib import Path

from yaradec.production.models import Policy
from yaradec.verification.attestation import AttestationError, policy_digest
from yaradec.verification.sandbox import sandbox_policy
from yaradec.verification.trust import host_binding, trusted_attestation

ROOT = Path("/home/yaradec/phase22")
OLD = Path("/home/yaradec/phase19")


def main() -> None:
    binding = host_binding()
    previous = json.loads((OLD / "attestation.json").read_text())
    assert binding["docker_id"] == previous["execution_binding"]["docker_id"]
    assert binding["runtime_sha256"] == previous["execution_binding"]["runtime_sha256"]
    public = Path("/etc/yaradec/attestation-signing-public.pem")
    key_id = hashlib.sha256(public.read_bytes()).hexdigest()
    assert key_id == "cf668ece287239fc9126e88aa21fcf2d058cc9dda41a1d5354676ab1a740a5e9"
    trust = json.loads((OLD / "validation-trust.json").read_text())
    trust["keys"][key_id]["host_ids"] = [binding["host_id"]]
    trust["isolation_test_suite_sha256"] = hashlib.sha256(
        (ROOT / "scripts/phase12_sandbox_tests.py").read_bytes()
    ).hexdigest()
    target = ROOT / "validation-trust-final.json"
    if target.exists():
        assert json.loads(target.read_text()) == trust
    else:
        target.write_text(json.dumps(trust, indent=2) + "\n")
        target.chmod(0o444)
    shutil.copyfile(public, ROOT / "attestation-signing-public.pem")
    (ROOT / "host-identity-final.json").write_text(
        json.dumps(
            {
                "binding": binding,
                "machine_id": Path("/etc/machine-id").read_text().strip(),
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "kernel": platform.release(),
                "architecture": platform.machine(),
                "authorization": "Phase 22 user instruction; existing project VM only",
                "same_docker_identity": True,
                "same_runtime_binary": True,
                "same_public_key": True,
                "key_expiry_unchanged": trust["keys"][key_id]["expires_at"],
            },
            indent=2,
        )
        + "\n"
    )
    runtime = subprocess.check_output(["runsc", "--version"], text=True).strip()
    results = []
    for version in ("4.5.2", "4.5.8"):
        directory = ROOT / ("signed-final-" + version)
        if not directory.exists():
            continue
        record = json.loads((directory / "attestation.json").read_text())
        kwargs = dict(
            expected_image=record["image_digest"],
            expected_policy=policy_digest(sandbox_policy(Policy())),
            runtime_version=runtime,
            host_architecture=platform.machine(),
            host_kernel=platform.release(),
        )
        accepted = trusted_attestation(
            directory / "attestation.json", directory / "attestation.sig", target, binding, **kwargs
        )
        checks = {"fresh_signature_accepted": accepted.accepted}
        for label, changed in (
            ("wrong_boot_rejected", {**binding, "host_id": "0" * 64}),
            ("wrong_runtime_rejected", {**binding, "runtime_sha256": "0" * 64}),
        ):
            try:
                trusted_attestation(
                    directory / "attestation.json",
                    directory / "attestation.sig",
                    target,
                    changed,
                    **kwargs,
                )
                checks[label] = False
            except AttestationError as exc:
                checks[label] = str(exc)
        results.append(
            {
                "version": version,
                "image": record["image_digest"],
                "checks": checks,
                "attestation": accepted.to_dict(),
            }
        )
    if results:
        (ROOT / "fresh-verification.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps({"binding": binding, "verified_versions": [r["version"] for r in results]}))


if __name__ == "__main__":
    main()
