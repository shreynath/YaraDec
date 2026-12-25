"""Benign paired memory scans, with current trust rechecked before every job."""

import hashlib
import json
import platform
import subprocess
from pathlib import Path

from phase12_sandbox_tests import execute

from yaradec.production.models import Policy
from yaradec.verification.attestation import policy_digest
from yaradec.verification.sandbox import sandbox_policy
from yaradec.verification.trust import host_binding, trusted_attestation

ROOT = Path("/home/yaradec/phase23")


def main():
    signed = ROOT / "legacy/signed-runtime"
    image = json.loads((signed / "attestation.json").read_text())["image_digest"]
    assert (
        subprocess.check_output(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"], text=True
        ).strip()
        == image
    )
    runtime = subprocess.check_output(["runsc", "--version"], text=True).strip()
    binding = host_binding()

    def authorize():
        assert host_binding() == binding
        return trusted_attestation(
            signed / "attestation.json",
            signed / "attestation.sig",
            ROOT / "validation-trust-420.json",
            binding,
            expected_image=image,
            expected_policy=policy_digest(sandbox_policy(Policy())),
            runtime_version=runtime,
            host_architecture=platform.machine(),
            host_kernel=platform.release(),
        )

    fixtures = ROOT / "legacy/fixtures"
    samples = {
        "empty.bin": b"",
        "positive.bin": b"MZ"
        + b" " * 46
        + b" benign benign ALPHA alpha beta benign42 bemign00 BE12NG ",
        "negative.bin": b"no matching marker",
        "regex-overlap.bin": b"benign42benign43bemign19benign4bemign000",
        "hex-positive.bin": b"BE12NG BE123MG BE1234NG",
    }
    for name, data in samples.items():
        (fixtures / name).write_bytes(data)
    rows = []
    for candidate in sorted(fixtures.glob("*-recovered.yarc")):
        original = candidate.name.replace("-recovered", "")
        for sample in samples:
            authorize()
            result = execute(
                "runsc",
                image,
                fixtures,
                [
                    "--rules",
                    "/input/" + original,
                    "--candidate",
                    "/input/" + candidate.name,
                    "/input/" + sample,
                ],
                entrypoint="/opt/yaradec/exact-scanner",
                memory_mb=1024,
                timeout=30,
            )
            assert result["returncode"] == 0, result
            output = json.loads(result["stdout"])
            assert output["engine"]["version"] == "4.2.0"
            assert output["comparison"]["scan_errors"] == 0
            rows.append(
                {
                    "fixture": original,
                    "sample": sample,
                    "comparison": output["comparison"],
                    "observation": output,
                    "execution": result,
                }
            )
            print(original, sample, output["comparison"], flush=True)
    authorize()
    (ROOT / "legacy/runtime-results.json").write_text(
        json.dumps(
            {
                "schema": "yaradec.phase23-legacy-runtime/v1",
                "image": image,
                "host_binding": binding,
                "attestation_sha256": hashlib.sha256(
                    (signed / "attestation.json").read_bytes()
                ).hexdigest(),
                "rows": rows,
                "scope": (
                    "50 benign finite paired memory scans; no process scans; no publisher artifact"
                ),
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
