"""Execute the frozen exact-runtime protocol on the attested runsc host."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import time
from pathlib import Path
from typing import Any

from yaradec.production.models import Policy
from yaradec.verification.attestation import load_attestation, policy_digest
from yaradec.verification.sandbox import sandbox_policy

IMAGE = "yaradec-native-sandbox:4.5.8-phase12"
COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def runsc_version() -> str:
    return subprocess.run(
        ["runsc", "--version"], check=True, capture_output=True, text=True, timeout=10
    ).stdout.strip()


def image_id() -> str:
    return subprocess.run(
        ["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("--attestation", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    immutable_image = image_id()
    runtime = runsc_version()
    policy = sandbox_policy(Policy())
    attestation = load_attestation(
        args.attestation,
        expected_image=immutable_image,
        expected_policy=policy_digest(policy),
        runtime_version=runtime,
        host_architecture=platform.machine(),
        host_kernel=platform.release(),
    )
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(args.public_key),
            "-rawin",
            "-in",
            str(args.attestation),
            "-sigfile",
            str(args.signature),
        ],
        check=True,
        capture_output=True,
        timeout=10,
    )
    source = args.input.resolve()
    started = time.monotonic()
    completed = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--runtime",
            "runsc",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            str(policy["pids_limit"]),
            "--memory",
            f"{policy['memory_mb']}m",
            "--memory-swap",
            f"{policy['memory_swap_mb']}m",
            "--cpus",
            str(policy["cpus"]),
            "--user",
            f"{policy['uid']}:{policy['gid']}",
            "--tmpfs",
            f"/tmp:rw,nosuid,nodev,noexec,size={policy['temporary_mib']}m,"
            f"mode=700,uid={policy['uid']},gid={policy['gid']}",
            "--mount",
            f"type=bind,src={source},dst=/input,readonly",
            "--entrypoint",
            "/opt/yaradec/job",
            immutable_image,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=policy["wall_seconds"],
    )
    result: dict[str, Any] = json.loads(completed.stdout)
    engine = result.get("engine", {})
    comparison = result.get("comparison", {})
    checks = {
        "attestation_accepted": attestation.accepted,
        "attestation_signature_verified": True,
        "exact_yara_version": engine.get("version") == "4.5.8",
        "exact_yara_commit": engine.get("commit") == COMMIT,
        "arena_version_21": engine.get("arena_file_version") == 21,
        "all_samples_agreed": comparison.get("samples") == comparison.get("agreed"),
        "zero_scan_errors": comparison.get("scan_errors") == 0,
    }
    report = {
        "schema": "yaradec.phase13-attested-protocol/v1",
        "runtime": "runsc",
        "runtime_version": runtime,
        "image_digest": immutable_image,
        "attestation_identifier": attestation.identifier,
        "attestation_sha256": digest(args.attestation),
        "signature_sha256": digest(args.signature),
        "public_key_sha256": digest(args.public_key),
        "checks": checks,
        "passed": all(checks.values()),
        "duration_seconds": time.monotonic() - started,
        "result": result,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
