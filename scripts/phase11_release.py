"""Build and verify the local 0.3.0 release candidate twice."""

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

ROOT = Path(__file__).resolve().parents[1]
EPOCH = 1795478400
VERSION = "0.3.0"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalized_sdist(source: Path, target: Path) -> None:
    with tarfile.open(source) as original, target.open("wb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=EPOCH) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for item in sorted(original.getmembers(), key=lambda value: value.name):
                    if not (item.isfile() or item.isdir()):
                        raise ValueError("release contains a special archive member")
                    item.uid = item.gid = 0
                    item.uname = item.gname = ""
                    item.mtime = EPOCH
                    item.pax_headers = {}
                    item.mode = 0o755 if item.isdir() or item.name.endswith(".sh") else 0o644
                    archive.addfile(
                        item, original.extractfile(item) if item.isfile() else None
                    )


def image_id(name: str) -> str:
    return subprocess.run(
        ["docker", "image", "inspect", name, "--format", "{{.Id}}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def main() -> None:
    output = ROOT / "build/phase11/release"
    output.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH), PYTHONHASHSEED="0")
    with tempfile.TemporaryDirectory(prefix="yaradec-phase11-release-") as scratch:
        temporary = Path(scratch)
        sources = []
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
        wheels = []
        for index in range(2):
            extracted = temporary / f"extracted-{index}"
            extracted.mkdir()
            with tarfile.open(source_archive) as archive:
                archive.extractall(extracted, filter="data")
            destination = temporary / f"wheel-{index}"
            subprocess.run(
                [
                    sys.executable, "-m", "build", "--wheel", "--outdir", str(destination),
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
        required = {
            "yaradec/service/001_initial.sql",
            "yaradec/service/002_phase11.sql",
            "yaradec/service/dashboard.html",
            "yaradec/service/dashboard.js",
        }
        with zipfile.ZipFile(wheel) as archive:
            names = set(archive.namelist())
            if not required.issubset(names):
                raise RuntimeError("wheel is missing service assets")
            if any("build/phase" in name or ".env" in name for name in names):
                raise RuntimeError("wheel contains a private build path")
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
                command, "analyze", ROOT / "tests/fixtures/production_namespaced.yarc",
                "--json", "-o", temporary / "clean-results",
            ],
            check=True,
            capture_output=True,
            text=True,
            cwd=temporary,
        )
        recovered = json.loads(analysis.stdout)["recoveries"][0]["status"]
        protocol = ROOT / "build/phase11/trusted-runc-protocol.json"
        sbom = ROOT / "build/phase11/sbom.cdx.json"
        report = {
            "schema": "yaradec.release-candidate/v1",
            "version": VERSION,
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
            "sbom_sha256": digest(sbom),
            "images": {
                "application": image_id("yaradec:0.3.0-local"),
                "gateway": image_id("yaradec-gateway:0.3.0-local"),
                "native_scanner": image_id("yaradec-native-sandbox:4.5.8-phase11"),
                "native_build_base": image_id("yaradec-yara:4.5.8"),
            },
            "native_runtime": {
                "yara_version": "4.5.8",
                "commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
                "trusted_protocol_sha256": digest(protocol),
                "untrusted_isolation_attested": False,
            },
            "published": False,
            "contains_customer_artifacts": False,
        }
        (output / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
