"""Exercise the distributed contributor ZIP from integrity check through local deletion."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import venv
import zipfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "build/phase14/release/yaradec-0.5.0rc1-contributor-kit.zip"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="yaradec-phase15-onboarding-") as raw:
        temporary = Path(raw)
        kit = temporary / "kit"
        kit.mkdir()
        with zipfile.ZipFile(PACKAGE) as archive:
            if any(
                Path(name).is_absolute() or ".." in Path(name).parts for name in archive.namelist()
            ):
                raise RuntimeError("package contains an unsafe member path")
            archive.extractall(kit)
        expected: dict[str, str] = {}
        for line in (kit / "SHA256SUMS").read_text().splitlines():
            checksum, name = line.split("  ", 1)
            expected[name] = checksum
        integrity = {name: digest(kit / name) == checksum for name, checksum in expected.items()}
        if not integrity or not all(integrity.values()):
            raise RuntimeError("package member integrity failed")

        environment = temporary / "environment"
        venv.EnvBuilder(with_pip=True).create(environment)
        python = environment / "bin/python"
        command = environment / "bin/yaradec"
        wheel = next(kit.glob("yaradec-*.whl"))
        subprocess.run(
            [python, "-m", "pip", "install", "--no-deps", wheel], check=True, capture_output=True
        )
        version = subprocess.run(
            [command, "--version"], check=True, capture_output=True, text=True
        ).stdout.strip()
        doctor = json.loads(
            subprocess.run(
                [command, "pilot", "doctor"], check=True, capture_output=True, text=True
            ).stdout
        )
        artifact = kit / "production_namespaced.yarc"
        provenance = {
            "schema": "yaradec.provenance/v3",
            "artifact_sha256": digest(artifact),
            "participant_id": "phase15-control",
            "producer_identifier": "yaradec",
            "provenance_class": "C",
            "acquisition_date": "2026-11-28",
            "claimed_yara_version": "4.5.8",
            "build_platform": "release control",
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
            "authorization_reference": "project-owned control",
            "known_fixture_reuse": True,
            "overlap_review": "internal-control",
            "submission_timestamp": datetime.now(UTC).isoformat(),
        }
        provenance_path = temporary / "provenance.json"
        provenance_path.write_text(json.dumps(provenance))
        ledger = temporary / "first-attempts"
        subprocess.run(
            [
                command,
                "pilot",
                "evaluate",
                artifact,
                "--mode",
                "local",
                "--provenance",
                provenance_path,
                "--ledger",
                ledger,
            ],
            check=True,
            capture_output=True,
        )
        consent = {
            "schema": "yaradec.export-consent/v1",
            "permission_to_share": True,
            "permitted_fields": [
                "tool",
                "input_sha256",
                "format",
                "recovery",
                "verification",
                "metrics",
                "errors",
                "sealed_at",
            ],
        }
        consent_path = temporary / "consent.json"
        consent_path.write_text(json.dumps(consent))
        bundle = temporary / "evidence.json"
        attempt = ledger / digest(artifact)
        subprocess.run(
            [command, "pilot", "export", attempt, "--consent", consent_path, "--output", bundle],
            check=True,
            capture_output=True,
        )
        validation = json.loads(
            subprocess.run(
                [command, "pilot", "validate", bundle], check=True, capture_output=True, text=True
            ).stdout
        )
        payload = bundle.read_text()
        privacy = {
            "no_artifact_bytes": artifact.read_bytes().hex() not in payload,
            "no_recovered_source_field": '"sources"' not in payload,
            "no_plaintext_fixture_string": "namespace-hit" not in payload,
            "no_local_paths": str(temporary) not in payload,
        }
        # TemporaryDirectory removal is the local-only deletion exercise.
        report = {
            "schema": "yaradec.phase15-clean-onboarding/v1",
            "generated_at": datetime.now(UTC).isoformat(),
            "package_sha256": digest(PACKAGE),
            "member_integrity": integrity,
            "version": version,
            "doctor": doctor,
            "evaluation_sealed": (attempt / "seal.json").is_file(),
            "bundle_validation": validation,
            "privacy_checks": privacy,
            "class_c_only": True,
            "qualifies_as_external_evidence": False,
            "temporary_data_deletion": "completed when isolated run directory closed",
            "passed": all(integrity.values())
            and all(privacy.values())
            and validation.get("integrity_valid") is True,
        }
        output = ROOT / "build/phase15/clean-onboarding.json"
        output.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        if not report["passed"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
