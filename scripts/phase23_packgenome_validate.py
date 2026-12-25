"""VM-only compilation and finite scans of frozen post-adaptation candidates."""

import hashlib
import json
import os
import platform
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from phase12_sandbox_tests import base_command

from yaradec.production.models import Policy
from yaradec.verification.attestation import policy_digest
from yaradec.verification.sandbox import sandbox_policy
from yaradec.verification.trust import host_binding, trusted_attestation

ROOT = Path("/home/yaradec/phase23")


def main():
    signed = ROOT / "legacy/signed-runtime"
    image = json.loads((signed / "attestation.json").read_text())["image_digest"]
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

    def execute(directory, arguments, destination, entrypoint="/bin/sh"):
        authorize()
        name = "yaradec-phase23-" + uuid.uuid4().hex
        command = (
            base_command(
                "runsc",
                image,
                name,
                directory,
                memory_mb=1024,
                cpus=1,
                pids=32,
                entrypoint=entrypoint,
            )
            + arguments
        )
        start = time.monotonic()
        reason = None
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            process = subprocess.Popen(command, stdout=stdout, stderr=stderr)
            try:
                while process.poll() is None:
                    if time.monotonic() - start > 120:
                        reason = "TIMEOUT"
                    if (
                        os.fstat(stdout.fileno()).st_size + os.fstat(stderr.fileno()).st_size
                        > 64 * 1024**2
                    ):
                        reason = "OUTPUT_LIMIT"
                    if reason:
                        subprocess.run(
                            ["docker", "kill", name], capture_output=True, timeout=10, check=False
                        )
                        break
                    time.sleep(0.05)
                code = process.wait(timeout=10)
                size = os.fstat(stdout.fileno()).st_size + os.fstat(stderr.fileno()).st_size
                if size > 64 * 1024**2:
                    reason = "OUTPUT_LIMIT"
                stdout.seek(0)
                stderr.seek(0)
                if not reason:
                    destination.write_bytes(stdout.read(64 * 1024**2))
                errors = stderr.read(1024 * 1024).decode(errors="replace")
                inspect = subprocess.run(
                    ["docker", "inspect", name], capture_output=True, text=True, timeout=10
                )
                state = json.loads(inspect.stdout)[0] if inspect.returncode == 0 else {}
                return {
                    "returncode": code,
                    "rejection": reason,
                    "seconds": time.monotonic() - start,
                    "stderr": errors,
                    "state": state.get("State"),
                    "configured": state.get("HostConfig"),
                    "command": command,
                    "stdout_sha256": hashlib.sha256(destination.read_bytes()).hexdigest()
                    if destination.exists()
                    else None,
                }
            finally:
                subprocess.run(
                    ["docker", "rm", "-f", name], capture_output=True, timeout=10, check=False
                )
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)

    root = ROOT / "legacy/packgenome"
    records = json.loads((root / "results.json").read_text())
    results = []
    for row in records:
        directory = root / row["sha256"]
        manifest = json.loads((directory / "bundle.json").read_text())
        (directory / "compile.tsv").write_text(
            "".join(f"{r['namespace']}\t/input/{r['source']}\n" for r in manifest)
        )
        candidate = directory / "candidate.yarc"
        compilation = execute(
            directory,
            [
                "-ec",
                (
                    "/opt/yaradec/nscompile /tmp/candidate.yarc /input/compile.tsv; cat /"
                    "tmp/candidate.yarc"
                ),
            ],
            candidate,
        )
        result = {
            "sha256": row["sha256"],
            "complete_source": row["complete_source_bundle"],
            "compilation": compilation,
            "compiler_provenance": "pinned candidate 4.2.0; publisher compiler unknown",
            "image": image,
            "runtime": [],
        }
        if compilation["returncode"] == 0 and not compilation["rejection"]:
            original = directory / "original.yarc"
            result["byte_identical"] = original.read_bytes() == candidate.read_bytes()
            for sample in ("empty.bin", "text.bin", "synthetic-pe.bin"):
                observation = directory / (sample + ".result.json")
                run = execute(
                    directory,
                    [
                        "--rules",
                        "/input/original.yarc",
                        "--candidate",
                        "/input/candidate.yarc",
                        "/input/" + sample,
                    ],
                    observation,
                    "/opt/yaradec/exact-scanner",
                )
                parsed = (
                    json.loads(observation.read_text())
                    if run["returncode"] == 0 and not run["rejection"]
                    else None
                )
                result["runtime"].append(
                    {
                        "sample": sample,
                        "execution": run,
                        "comparison": parsed.get("comparison") if parsed else None,
                    }
                )
        results.append(result)
        (root / "validation.json").write_text(json.dumps(results, indent=2) + "\n")
        print(row["sha256"], compilation["returncode"], result.get("byte_identical"), flush=True)
    authorize()


if __name__ == "__main__":
    main()
