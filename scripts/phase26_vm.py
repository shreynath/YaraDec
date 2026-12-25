"""Explicit seven-day reauthorization of the preserved project VM, after fresh probes.

Run as root on that VM only. The existing private key is used by OpenSSL in place.
Historical trust and signatures are never modified; no service is exposed.
"""

import hashlib
import json
import os
import platform
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

from yaradec.production.models import Policy
from yaradec.production.runner import analyze_file
from yaradec.verification.attestation import AttestationError, policy_digest
from yaradec.verification.sandbox import sandbox_policy
from yaradec.verification.trust import host_binding, trusted_attestation

ROOT = Path("/home/yaradec/phase26")
OUT = ROOT / "evidence"


def save(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2) + "\n")


def main():
    OUT.mkdir(exist_ok=True)
    binding = host_binding()
    old = json.loads(Path("/home/yaradec/phase22/host-identity-final.json").read_text())
    assert binding["docker_id"] == old["binding"]["docker_id"]
    assert binding["runtime_sha256"] == old["binding"]["runtime_sha256"]
    public = Path("/etc/yaradec/attestation-signing-public.pem").read_bytes()
    key_id = hashlib.sha256(public).hexdigest()
    assert key_id == "cf668ece287239fc9126e88aa21fcf2d058cc9dda41a1d5354676ab1a740a5e9"
    (OUT / "attestation-signing-public.pem").write_bytes(public)
    now = datetime.now(UTC)
    suite = ROOT / "scripts/phase12_sandbox_tests.py"
    trust = {
        "schema": "yaradec.attestation-trust/v1",
        "isolation_test_suite_sha256": hashlib.sha256(suite.read_bytes()).hexdigest(),
        "keys": {
            key_id: {
                "public_key": "attestation-signing-public.pem",
                "host_ids": [binding["host_id"]],
                "revoked": False,
                "not_before": now.isoformat(),
                "expires_at": (now + timedelta(days=7)).isoformat(),
            }
        },
    }
    target = OUT / "validation-trust.json"
    if target.exists():
        existing = json.loads(target.read_text())
        assert existing["isolation_test_suite_sha256"] == trust["isolation_test_suite_sha256"]
        assert existing["keys"][key_id]["host_ids"] == [binding["host_id"]]
        assert datetime.fromisoformat(existing["keys"][key_id]["expires_at"]) > now
        trust = existing
        now = datetime.fromisoformat(trust["keys"][key_id]["not_before"])
    else:
        save("validation-trust.json", trust)
        target.chmod(0o444)
    save(
        "host-identity.json",
        {
            "binding": binding,
            "kernel": platform.release(),
            "architecture": platform.machine(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "machine_id": Path("/etc/machine-id").read_text().strip(),
            "authorization": (
                "Phase26 user request to restore existing VM and issue fresh attestations"
            ),
            "new_trust_interval": trust["keys"][key_id],
            "old_expired_trust_unchanged": True,
            "private_key_exported": False,
        },
    )
    runtime = subprocess.check_output(["runsc", "--version"], text=True).strip()
    rows = []
    cases = [
        ("4.5.8", "/home/yaradec/phase22/signed-final-4.5.8"),
        ("4.5.2", "/home/yaradec/phase22/signed-final-4.5.2"),
        ("module-probe", "/home/yaradec/phase23/imports/signed-probe"),
        ("4.2.0", "/home/yaradec/phase23/legacy/signed-runtime"),
    ]
    for label, previous in cases:
        raw = json.loads((Path(previous) / "attestation.json").read_text())
        image = raw["image_digest"]
        assert (
            subprocess.check_output(
                ["docker", "image", "inspect", image, "--format", "{{.Id}}"], text=True
            ).strip()
            == image
        )
        signed = OUT / ("signed-" + label)
        if (
            label == "module-probe"
            and signed.exists()
            and not (signed / "attestation.sig").exists()
        ):
            rows.append(
                {
                    "image": label,
                    "digest": image,
                    "accepted": False,
                    "blocker": "Crash-containment probe failed twice with unchanged limits",
                }
            )
            save("images.json", rows)
            continue
        if signed.exists() and not (signed / "attestation.sig").exists():
            suffix = datetime.now(UTC).strftime("%H%M%S")
            signed.rename(OUT / (label + "-failed-" + suffix))
            (OUT / (label + "-probes.log")).rename(OUT / (label + "-failed-" + suffix + ".log"))
        if not signed.exists():
            with (OUT / (label + "-probes.log")).open("w") as log:
                result = subprocess.run(
                    [
                        "python3",
                        str(ROOT / "scripts/phase14_attest.py"),
                        "--suite",
                        str(suite),
                        "--private-key",
                        "/etc/yaradec/attestation-signing-key.pem",
                        "--public-key",
                        str(OUT / "attestation-signing-public.pem"),
                        "--output",
                        str(signed),
                        "--image",
                        image,
                        "--trust",
                        str(target),
                        "--api-url",
                        "http://10.0.2.2:8745/health/ready",
                    ],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=300,
                )
            if result.returncode:
                save("native-status.json", {"status": "BLOCKED_PROBE_FAILURE", "image": label})
                raise RuntimeError("fresh isolation suite failed: " + label)
        kwargs = dict(
            expected_image=image,
            expected_policy=policy_digest(sandbox_policy(Policy())),
            runtime_version=runtime,
            host_architecture=platform.machine(),
            host_kernel=platform.release(),
        )
        record = trusted_attestation(
            signed / "attestation.json", signed / "attestation.sig", target, binding, **kwargs
        )
        negatives = {}
        for name, identity, extras in [
            ("wrong_boot", {**binding, "host_id": "0" * 64}, {}),
            ("wrong_runtime", {**binding, "runtime_sha256": "0" * 64}, {}),
            ("wrong_image", binding, {"expected_image": "sha256:" + "0" * 64}),
            ("expired", binding, {"now": now + timedelta(days=8)}),
        ]:
            try:
                trusted_attestation(
                    signed / "attestation.json",
                    signed / "attestation.sig",
                    target,
                    identity,
                    **{**kwargs, **extras},
                )
            except AttestationError as exc:
                negatives[name] = str(exc)
            else:
                raise AssertionError("accepted " + name)
        rows.append(
            {
                "image": label,
                "digest": image,
                "accepted": record.accepted,
                "expires_at": record.expires_at,
                "tests": record.isolation_tests,
                "negative_controls": negatives,
            }
        )
        save("images.json", rows)
        print(label, "fresh probes and signature PASS", flush=True)
    signed = OUT / "signed-4.5.8"
    image = rows[0]["digest"]
    os.environ.update(
        YARADEC_SANDBOX_IMAGE_ID=image,
        YARADEC_SANDBOX_IMAGE=image,
        YARADEC_SANDBOX_ATTESTATION=str(signed / "attestation.json"),
        YARADEC_SANDBOX_SIGNATURE=str(signed / "attestation.sig"),
        YARADEC_SANDBOX_TRUST=str(target),
        YARADEC_SANDBOX_WORK_ROOT=str(ROOT / "jobs"),
    )
    runs = []
    for index in range(3):
        result = analyze_file(
            ROOT / "src/yaradec/data/demo.yarc", ROOT / "results", verify="exact", resume=False
        )
        save(f"analysis-{index}.json", result)
        assert all(r["verification"]["status"] == "VERIFIED" for r in result["recoveries"])
        assert result["recoveries"] and not list((ROOT / "jobs").iterdir())
        runs.append(
            {
                "run": index,
                "status": result["status"],
                "native": "VERIFIED",
                "cleanup": "PASS",
                "cache_hit": result["cache_hit"],
            }
        )
    save(
        "native-status.json",
        {
            "status": "READY_CURRENT_VM_ONLY",
            "images": rows,
            "production_4.5.8_runs": runs,
            "macos_native": "UNAVAILABLE",
            "other_versions": "research runtimes; production adapter is 4.5.8",
            "host_binding": host_binding(),
        },
    )


if __name__ == "__main__":
    main()
