"""Build reproducible 0.5.0rc1 artifacts and self-service external-validation kits."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from phase12_release import normalized_sdist

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.5.0rc1"
EPOCH = 1795737600
ZIP_TIME = (2026, 11, 27, 0, 0, 0)


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def package(path: Path, files: dict[str, Path]) -> dict[str, object]:
    payloads = {name: source.read_bytes() for name, source in files.items()}
    payloads["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(payloads.items())
    ).encode()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(name, ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return {
        "path": path.relative_to(ROOT).as_posix(),
        "sha256": digest(path),
        "bytes": path.stat().st_size,
        "entries": sorted(payloads),
    }


def main() -> None:
    release = ROOT / "build/phase14/release"
    release.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH), PYTHONHASHSEED="0")
    with tempfile.TemporaryDirectory(prefix="yaradec-phase14-release-") as raw:
        temporary = Path(raw)
        sdists: list[Path] = []
        wheels: list[Path] = []
        for index in range(2):
            sdist_out = temporary / f"sdist-{index}"
            subprocess.run(
                [sys.executable, "-m", "build", "--sdist", "--outdir", sdist_out, ROOT],
                check=True,
                env=environment,
                capture_output=True,
            )
            normalized = temporary / f"normalized-{index}.tar.gz"
            normalized_sdist(next(sdist_out.glob("*.tar.gz")), normalized)
            sdists.append(normalized)
        if digest(sdists[0]) != digest(sdists[1]):
            raise RuntimeError("source archive reproducibility failed")
        source = release / f"yaradec-{VERSION}.tar.gz"
        source.write_bytes(sdists[0].read_bytes())
        with tarfile.open(source) as archive:
            names = {name.split("/", 1)[1] for name in archive.getnames() if "/" in name}
            required = {
                "src/yaradec/pilot/cli.py",
                "src/yaradec/pilot/workflow.py",
                "src/yaradec/verification/trust.py",
                "scripts/phase14_attest.py",
                "docs/PHASE14_CONTRIBUTOR_PACKAGE.md",
                "docs/PHASE14_OPERATOR_APPROVAL.md",
            }
            if not required <= names:
                raise RuntimeError(f"source archive missing {sorted(required - names)}")
            forbidden = ("private.pem", "api-token", "private-results", "test-postgres.env")
            if any(any(value in name for value in forbidden) for name in names):
                raise RuntimeError("source archive contains private material")
        for index in range(2):
            extracted = temporary / f"source-{index}"
            extracted.mkdir()
            with tarfile.open(source) as archive:
                archive.extractall(extracted, filter="data")
            wheel_out = temporary / f"wheel-{index}"
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "build",
                    "--wheel",
                    "--outdir",
                    wheel_out,
                    next(extracted.iterdir()),
                ],
                check=True,
                env=environment,
                capture_output=True,
            )
            wheels.append(next(wheel_out.glob("*.whl")))
        if digest(wheels[0]) != digest(wheels[1]):
            raise RuntimeError("wheel reproducibility failed")
        wheel = release / wheels[0].name
        wheel.write_bytes(wheels[0].read_bytes())
        with zipfile.ZipFile(wheel) as archive:
            required = {
                "yaradec/pilot/cli.py",
                "yaradec/pilot/workflow.py",
                "yaradec/pilot/evidence-bundle-v1.json",
                "yaradec/verification/trust.py",
            }
            if not required <= set(archive.namelist()):
                raise RuntimeError(f"wheel missing {sorted(required - set(archive.namelist()))}")
        clean = temporary / "clean"
        venv.EnvBuilder(with_pip=True).create(clean)
        command = clean / "bin/yaradec"
        subprocess.run(
            [clean / "bin/python", "-m", "pip", "install", "--no-deps", wheel],
            check=True,
            capture_output=True,
        )
        doctor = json.loads(
            subprocess.run(
                [command, "pilot", "doctor"], check=True, capture_output=True, text=True
            ).stdout
        )
        demo = ROOT / "tests/fixtures/production_namespaced.yarc"
        provenance = {
            "schema": "yaradec.provenance/v3",
            "artifact_sha256": digest(demo),
            "participant_id": "release-control",
            "producer_identifier": "yaradec",
            "provenance_class": "C",
            "acquisition_date": "2026-11-27",
            "claimed_yara_version": "4.5.8",
            "build_platform": None,
            "compilation_method": "project fixture",
            "permission_to_analyze": True,
            "permission_to_retain": False,
            "permission_to_disclose_results": True,
            "permission_to_redistribute": True,
            "retain_recovered_source": False,
            "source_ground_truth_available": False,
            "ground_truth_commitment": None,
            "confidentiality_restrictions": "none",
            "provenance_evidence_type": "internal-control",
            "authorization_reference": "project-owned release control",
            "known_fixture_reuse": True,
            "overlap_review": "internal-control",
            "submission_timestamp": "2026-11-27T00:00:00-06:00",
        }
        provenance_path = temporary / "provenance.json"
        provenance_path.write_text(json.dumps(provenance))
        subprocess.run(
            [
                command,
                "pilot",
                "evaluate",
                demo,
                "--mode",
                "local",
                "--provenance",
                provenance_path,
                "--ledger",
                temporary / "ledger",
            ],
            check=True,
            capture_output=True,
        )
        consent_path = temporary / "consent.json"
        consent_path.write_text(
            json.dumps(
                {
                    "schema": "yaradec.export-consent/v1",
                    "permission_to_share": True,
                    "permitted_fields": ["tool", "input_sha256", "recovery", "verification"],
                }
            )
        )
        bundle = temporary / "bundle.json"
        subprocess.run(
            [
                command,
                "pilot",
                "export",
                temporary / "ledger" / digest(demo),
                "--consent",
                consent_path,
                "--output",
                bundle,
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run([command, "pilot", "validate", bundle], check=True, capture_output=True)
        common = {
            wheel.name: wheel,
            "SUPPORTED_FORMATS.md": ROOT / "docs/SUPPORTED_FORMATS.md",
            "DATA_RETENTION.md": ROOT / "docs/DATA_RETENTION.md",
            "evidence-bundle-v1.schema.json": ROOT / "schemas/evidence-bundle-v1.json",
            "provenance-v3.schema.json": ROOT / "schemas/provenance-v3.json",
            "export-consent-v1.schema.json": ROOT / "schemas/export-consent-v1.json",
            "production_namespaced.yarc": demo,
        }
        contributor = package(
            release / f"yaradec-{VERSION}-contributor-kit.zip",
            {
                **common,
                "README.md": ROOT / "docs/PHASE14_CONTRIBUTOR_PACKAGE.md",
                "provenance.template.json": ROOT / "docs/PHASE14_PROVENANCE_TEMPLATE.json",
                "export-consent.template.json": ROOT / "docs/PHASE14_EXPORT_CONSENT_TEMPLATE.json",
            },
        )
        pilot = package(
            release / f"yaradec-{VERSION}-pilot-kit.zip",
            {
                **common,
                "README.md": ROOT / "docs/PHASE14_PILOT_PROTOCOL.md",
                "CONTRIBUTOR.md": ROOT / "docs/PHASE14_CONTRIBUTOR_PACKAGE.md",
                "API.md": ROOT / "docs/API.md",
                "INCIDENT_RESPONSE.md": ROOT / "docs/INCIDENT_RESPONSE.md",
                "pilot-session-v2.schema.json": ROOT / "schemas/pilot-session-v2.json",
                "pilot-session.template.json": ROOT / "docs/PHASE14_PILOT_SESSION_TEMPLATE.json",
            },
        )
        operator = package(
            release / f"yaradec-{VERSION}-operator-approval-kit.zip",
            {
                "APPROVAL.md": ROOT / "docs/PHASE14_OPERATOR_APPROVAL.md",
                "ATTESTATION_TRUST.md": ROOT / "docs/PHASE14_ATTESTATION_TRUST.md",
                "OUTREACH_DRAFTS.md": ROOT / "docs/PHASE14_OUTREACH_DRAFTS.md",
                "DEPLOYMENT.md": ROOT / "docs/PRIVATE_BETA_DEPLOYMENT.md",
                "OPERATIONS.md": ROOT / "docs/OPERATIONS.md",
                "INCIDENT_RESPONSE.md": ROOT / "docs/INCIDENT_RESPONSE.md",
                "THREAT_MODEL.md": ROOT / "docs/THREAT_MODEL.md",
                "attestation-trust-v1.schema.json": ROOT / "schemas/attestation-trust-v1.json",
                "sandbox-attestation-v2.schema.json": ROOT / "schemas/sandbox-attestation-v2.json",
                "attestation-trust.template.json": ROOT / "docs/PHASE14_TRUST_TEMPLATE.json",
                "operator-approval-v1.schema.json": ROOT / "schemas/operator-approval-v1.json",
                "operator-approval.template.json": ROOT
                / "docs/PHASE14_OPERATOR_APPROVAL_TEMPLATE.json",
            },
        )
    files = {
        path.name: {"sha256": digest(path), "bytes": path.stat().st_size}
        for path in (source, wheel)
    }
    report = {
        "schema": "yaradec.phase14-release-candidate/v1",
        "created_at": datetime.now(UTC).isoformat(),
        "version": VERSION,
        "source_reproduced_twice": True,
        "wheel_reproduced_twice": True,
        "clean_install_doctor": doctor,
        "clean_install_contributor_workflow": "PASSED",
        "files": files,
        "packages": [contributor, pilot, operator],
        "dependency_lock_sha256": digest(ROOT / "requirements-production-lock.txt"),
        "sbom_sha256": digest(ROOT / "build/phase14/sbom.cdx.json"),
        "private_beta_ready": False,
        "published": False,
        "contains_private_keys": False,
        "contains_external_artifacts": False,
        "contains_participant_data": False,
    }
    (release / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
