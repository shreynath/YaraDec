"""Run only staged benign controls on the freshly attested module-probe image."""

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
    signed = ROOT / "imports/signed-probe"
    attestation = json.loads((signed / "attestation.json").read_text())
    image = attestation["image_digest"]
    assert (
        subprocess.check_output(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"], text=True
        ).strip()
        == image
    )
    runtime = subprocess.check_output(["runsc", "--version"], text=True).strip()
    initial = host_binding()

    def authorize():
        binding = host_binding()
        assert binding == initial
        return trusted_attestation(
            signed / "attestation.json",
            signed / "attestation.sig",
            ROOT / "validation-trust.json",
            binding,
            expected_image=image,
            expected_policy=policy_digest(sandbox_policy(Policy())),
            runtime_version=runtime,
            host_architecture=platform.machine(),
            host_kernel=platform.release(),
        )

    samples = ["empty.bin", "text.bin", "synthetic-pe.bin", "benign-elf.bin"]
    records = []
    for pair in ("order", "duplicate", "placement"):
        for sample in samples:
            for mode in ("passive", "fail_elf", "stateful_pe"):
                pair_results = {}
                for side in ("left", "right"):
                    authorize()
                    result = execute(
                        "runsc",
                        image,
                        ROOT / "imports/fixtures",
                        [f"/input/{pair}-{side}.yarc", "/input/" + sample, mode],
                        entrypoint="/opt/yaradec/module-probe",
                        memory_mb=1024,
                        cpus=1,
                        timeout=30,
                        output_limit=256 * 1024,
                    )
                    assert result["returncode"] == 0, result
                    value = json.loads(result["stdout"])
                    assert value["version"] == "4.5.2"
                    assert value["commit"] == "688268d83983a0d61bb68ef3d8dfd28102b7d1b4"
                    pair_results[side] = {"observation": value, "container": result}
                left, right = [pair_results[side]["observation"] for side in ("left", "right")]

                def decisions(value):
                    return [e for e in value["events"] if e["event"] == "RULE"]

                records.append(
                    {
                        "pair": pair,
                        "sample": sample,
                        "callback_mode": mode,
                        "results": pair_results,
                        "events_equal": left["events"] == right["events"],
                        "rule_records_equal": decisions(left) == decisions(right),
                        "scan_errors_equal": left["scan_error"] == right["scan_error"],
                    }
                )
                print(pair, sample, mode, records[-1]["events_equal"], flush=True)
    authorize()
    report = {
        "schema": "yaradec.phase23-import-runtime/v1",
        "records": records,
        "image": image,
        "binding": initial,
        "runtime_version": runtime,
        "attestation_sha256": hashlib.sha256(
            (signed / "attestation.json").read_bytes()
        ).hexdigest(),
        "scope": "36 paired observations on four benign samples; no acquired binaries loaded",
        "modes": {
            "passive": "records callbacks without changing them",
            "fail_elf": "returns CALLBACK_ERROR for elf import",
            "stateful_pe": "returns CALLBACK_ERROR for pe after more than three unique imports",
        },
    }
    (ROOT / "imports/runtime-results.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
