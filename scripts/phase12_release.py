"""Build, reproduce, inspect and clean-install the local 0.4.0 candidate."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EPOCH = 1795478400
VERSION = "0.4.0"


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise RuntimeError(f"{path} is not a JSON object")
    return value


def normalized_sdist(source: Path, target: Path) -> None:
    with tarfile.open(source) as original, target.open("wb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=EPOCH) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for item in sorted(original.getmembers(), key=lambda value: value.name):
                    if not (item.isfile() or item.isdir()):
                        raise RuntimeError("source archive contains a special member")
                    item.uid = item.gid = 0
                    item.uname = item.gname = ""
                    item.mtime = EPOCH
                    item.pax_headers = {}
                    item.mode = 0o755 if item.isdir() or item.name.endswith(".sh") else 0o644
                    archive.addfile(item, original.extractfile(item) if item.isfile() else None)


def image_id(name: str) -> str:
    return subprocess.run(
        ["docker", "image", "inspect", name, "--format", "{{.Id}}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    ).stdout.strip()


def main() -> None:
    phase12 = ROOT / "build/phase12"
    output = phase12 / "release"
    output.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH), PYTHONHASHSEED="0")
    with tempfile.TemporaryDirectory(prefix="yaradec-phase12-release-") as scratch:
        temporary = Path(scratch)
        sources: list[Path] = []
        for index in range(2):
            raw = temporary / f"source-raw-{index}"
            subprocess.run(
                [sys.executable, "-m", "build", "--sdist", "--outdir", str(raw), str(ROOT)],
                check=True,
                env=environment,
            )
            normalized = temporary / f"source-normalized-{index}.tar.gz"
            normalized_sdist(next(raw.glob("*.tar.gz")), normalized)
            sources.append(normalized)
        if digest(sources[0]) != digest(sources[1]):
            raise RuntimeError("source archive reproducibility failed")
        source_archive = output / f"yaradec-{VERSION}.tar.gz"
        source_archive.write_bytes(sources[0].read_bytes())

        source_required = {
            "deploy/native/README.md",
            "deploy/native/install-runsc-ubuntu.sh",
            "native/security_probe.c",
            "schemas/sandbox-attestation-v1.json",
            "schemas/independent-intake-v2.json",
            "schemas/pilot-session-v1.json",
            "docs/PHASE12_REPORT.md",
            "scripts/phase12_sandbox_tests.py",
        }
        with tarfile.open(source_archive) as archive:
            source_names = {
                name.split("/", 1)[1] for name in archive.getnames() if "/" in name
            }
            if not source_required.issubset(source_names):
                missing = sorted(source_required - source_names)
                raise RuntimeError(f"source archive is missing: {missing}")
            forbidden = ("build/", "api-token", "private-results", "deployment.env")
            hidden_environment = any(
                "/.env" in name or name == ".env" for name in source_names
            )
            if hidden_environment or any(
                any(part in name for part in forbidden) for name in source_names
            ):
                raise RuntimeError("source archive contains private runtime material")

        wheels: list[Path] = []
        for index in range(2):
            extracted = temporary / f"extracted-{index}"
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
                    str(destination),
                    str(next(extracted.iterdir())),
                ],
                check=True,
                env=environment,
            )
            wheels.append(next(destination.glob("*.whl")))
        if digest(wheels[0]) != digest(wheels[1]):
            raise RuntimeError("wheel reproducibility failed")
        wheel = output / wheels[0].name
        wheel.write_bytes(wheels[0].read_bytes())
        wheel_required = {
            "yaradec/service/001_initial.sql",
            "yaradec/service/002_phase11.sql",
            "yaradec/service/003_phase12.sql",
            "yaradec/service/dashboard.html",
            "yaradec/service/dashboard.js",
        }
        with zipfile.ZipFile(wheel) as archive:
            names = set(archive.namelist())
            if not wheel_required.issubset(names):
                raise RuntimeError("wheel is missing service assets")
            if any("build/phase" in name or ".env" in name for name in names):
                raise RuntimeError("wheel contains private runtime material")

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
        recovered = json.loads(analysis.stdout)["recoveries"][0]["status"]

        isolation = load(phase12 / "sandbox/isolation-report.json")
        runsc = load(phase12 / "runsc-blocked/isolation-report.json")
        pilot = load(phase12 / "external-pilot-report.json")
        intake = load(phase12 / "controlled-intake/evaluation.json")
        security = load(phase12 / "security-review.json")
        preservation = load(phase12 / "phase11-preservation-check.json")
        evidence_files = [
            phase12 / "trusted-runc-protocol.json",
            phase12 / "sandbox/isolation-report.json",
            phase12 / "runsc-blocked/isolation-report.json",
            phase12 / "security-review.json",
            phase12 / "sbom.cdx.json",
            phase12 / "phase11-preservation-check.json",
        ]
        report = {
            "schema": "yaradec.release-candidate/v1",
            "version": VERSION,
            "date": "2026-11-26",
            "readiness": "LOCAL_PRIVATE_DEPLOYMENT_CANDIDATE",
            "private_beta_ready": False,
            "cli_version": version,
            "source_date_epoch": EPOCH,
            "source_reproduced_twice": True,
            "wheel_reproduced_twice": True,
            "clean_install_recovery": recovered,
            "files": {
                path.name: {"sha256": digest(path), "bytes": path.stat().st_size}
                for path in (source_archive, wheel)
            },
            "dependency_lock_sha256": digest(ROOT / "requirements-production-lock.txt"),
            "evidence": {
                path.relative_to(ROOT).as_posix(): digest(path) for path in evidence_files
            },
            "images": {
                "application": image_id("yaradec:0.4.0-local"),
                "gateway": image_id("yaradec-gateway:0.4.0-local"),
                "native_scanner": image_id("yaradec-native-sandbox:4.5.8-phase12"),
                "native_build_base": image_id("yaradec-yara:4.5.8"),
            },
            "native_runtime": {
                "yara_version": "4.5.8",
                "commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
                "runc_control_suite_passed": isolation["control_suite_passed"],
                "runsc_suite_passed": runsc["passed"],
                "untrusted_isolation_attested": runsc["accepted_attestation"],
            },
            "validation": {
                "phase11_preserved": preservation["passed"],
                "independent_class_a_b_artifacts": intake["independent_accepted"],
                "external_pilot_participants": pilot["participants"],
                "enabled_high_severity_findings": security[
                    "enabled_high_severity_findings"
                ],
            },
            "published": False,
            "contains_customer_artifacts": False,
            "contains_private_results": False,
        }
        (output / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
