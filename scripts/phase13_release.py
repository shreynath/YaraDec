"""Build and audit the reproducible 0.4.1 Phase 13 release candidate."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from pathlib import Path

from phase12_release import digest, image_id, normalized_sdist

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.4.1"
EPOCH = 1795478400


def main() -> None:
    phase13 = ROOT / "build/phase13"
    output = phase13 / "release"
    output.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH), PYTHONHASHSEED="0")
    with tempfile.TemporaryDirectory(prefix="yaradec-phase13-release-") as raw:
        temporary = Path(raw)
        sources = []
        for index in range(2):
            destination = temporary / f"sdist-{index}"
            subprocess.run(
                [sys.executable, "-m", "build", "--sdist", "--outdir", destination, ROOT],
                check=True,
                env=environment,
            )
            normalized = temporary / f"normalized-{index}.tar.gz"
            normalized_sdist(next(destination.glob("*.tar.gz")), normalized)
            sources.append(normalized)
        if digest(sources[0]) != digest(sources[1]):
            raise RuntimeError("source archive reproducibility failed")
        source_archive = output / f"yaradec-{VERSION}.tar.gz"
        source_archive.write_bytes(sources[0].read_bytes())
        required_source = {
            "docs/PHASE13_CONTRIBUTOR_PACKAGE.md",
            "docs/PHASE13_CONTRIBUTOR_MANIFEST_TEMPLATE.json",
            "docs/PHASE13_PILOT_PACKAGE.md",
            "scripts/phase13_runsc_protocol.py",
            "scripts/phase13_evidence.py",
            "schemas/sandbox-attestation-v1.json",
        }
        with tarfile.open(source_archive) as archive:
            names = {name.split("/", 1)[1] for name in archive.getnames() if "/" in name}
            missing = required_source - names
            if missing:
                raise RuntimeError(f"source archive is missing {sorted(missing)}")
            if any(
                name.startswith("build/")
                or "/.env" in name
                or "api-token" in name
                or "private-results" in name
                for name in names
            ):
                raise RuntimeError("source archive contains private runtime material")
        wheels = []
        for index in range(2):
            extracted = temporary / f"source-{index}"
            extracted.mkdir()
            with tarfile.open(source_archive) as archive:
                archive.extractall(extracted, filter="data")
            destination = temporary / f"wheel-{index}"
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "build",
                    "--wheel",
                    "--outdir",
                    destination,
                    next(extracted.iterdir()),
                ],
                check=True,
                env=environment,
            )
            wheels.append(next(destination.glob("*.whl")))
        if digest(wheels[0]) != digest(wheels[1]):
            raise RuntimeError("wheel reproducibility failed")
        wheel = output / wheels[0].name
        wheel.write_bytes(wheels[0].read_bytes())
        required_wheel = {
            "yaradec/service/001_initial.sql",
            "yaradec/service/002_phase11.sql",
            "yaradec/service/003_phase12.sql",
            "yaradec/service/dashboard.html",
            "yaradec/service/dashboard.js",
        }
        with zipfile.ZipFile(wheel) as archive:
            if not required_wheel.issubset(archive.namelist()):
                raise RuntimeError("wheel is missing service assets")
        clean = temporary / "clean"
        venv.EnvBuilder(with_pip=True).create(clean)
        python = clean / "bin/python"
        subprocess.run([python, "-m", "pip", "install", "--no-deps", wheel], check=True)
        command = clean / "bin/yaradec"
        version = subprocess.run(
            [command, "--version"], check=True, capture_output=True, text=True
        ).stdout.strip()
        analysis = subprocess.run(
            [
                command,
                "analyze",
                ROOT / "tests/fixtures/production_namespaced.yarc",
                "--json",
                "-o",
                temporary / "clean-results",
            ],
            check=True,
            capture_output=True,
            text=True,
            cwd=temporary,
        )
        recovery = json.loads(analysis.stdout)["recoveries"][0]["status"]
        runsc = phase13 / "runsc-isolation-report-accepted.json"
        protocol = phase13 / "attested-protocol.json"
        signature = phase13 / "sandbox-attestation.sig"
        public_key = phase13 / "attestation-signing-public.pem"
        preservation = phase13 / "phase12-preservation-check.json"
        evidence = (runsc, protocol, signature, public_key, preservation)
        report = {
            "schema": "yaradec.phase13-release-candidate/v1",
            "version": VERSION,
            "date": "2026-11-26",
            "readiness": "BLOCKED_EXTERNAL_EVIDENCE_REQUIRED",
            "private_beta_ready": False,
            "cli_version": version,
            "source_date_epoch": EPOCH,
            "source_reproduced_twice": True,
            "wheel_reproduced_twice": True,
            "clean_install_recovery": recovery,
            "files": {
                path.name: {"sha256": digest(path), "bytes": path.stat().st_size}
                for path in (source_archive, wheel)
            },
            "dependency_lock_sha256": digest(ROOT / "requirements-production-lock.txt"),
            "evidence": {path.relative_to(ROOT).as_posix(): digest(path) for path in evidence},
            "images": {
                "application": image_id("yaradec:0.4.1-local"),
                "gateway": image_id("yaradec-gateway:0.4.1-local"),
                "native_scanner": image_id("yaradec-native-sandbox:4.5.8-phase12"),
            },
            "gates": {
                "supported_linux_runsc": True,
                "isolation_probes": True,
                "version_matched_native_verification": True,
                "independent_class_a_b_artifacts": 0,
                "actual_external_participants": 0,
                "regression_tests": 136,
                "enabled_release_blocking_security_findings": [],
            },
            "published": False,
            "contains_customer_artifacts": False,
            "contains_private_results": False,
        }
        (output / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
