"""Build normalized source archive, duplicate wheels and verify a clean core install."""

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
EPOCH = 1795305600


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    out = ROOT / "build/phase10/release"
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH), PYTHONHASHSEED="0")
    with tempfile.TemporaryDirectory(prefix="yaradec-release-") as scratch:
        temp = Path(scratch)
        sources = []
        for index in range(2):
            raw = temp / f"raw-{index}"
            subprocess.run(
                [sys.executable, "-m", "build", "--sdist", "--outdir", str(raw), str(ROOT)],
                check=True,
                env=env,
            )
            original = next(raw.glob("*.tar.gz"))
            normalized = temp / f"normalized-{index}.tar.gz"
            # Normalize gzip and tar metadata without changing file payloads.
            with tarfile.open(original) as source, normalized.open("wb") as target:
                with gzip.GzipFile(
                    filename="", mode="wb", fileobj=target, mtime=EPOCH
                ) as compressed:
                    with tarfile.open(
                        fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT
                    ) as archive:
                        for item in sorted(source.getmembers(), key=lambda x: x.name):
                            if not (item.isdir() or item.isfile()):
                                raise ValueError("release contains special member")
                            item.uid = item.gid = 0
                            item.uname = item.gname = ""
                            item.mtime = EPOCH
                            item.pax_headers = {}
                            item.mode = (
                                0o755 if item.isdir() or item.name.endswith(".sh") else 0o644
                            )
                            archive.addfile(
                                item, source.extractfile(item) if item.isfile() else None
                            )
            sources.append(normalized)
        assert digest(sources[0]) == digest(sources[1]), "source reproducibility failed"
        normalized = out / original.name
        normalized.write_bytes(sources[0].read_bytes())
        wheels = []
        for index in range(2):
            folder = temp / str(index)
            folder.mkdir()
            with tarfile.open(normalized) as archive:
                archive.extractall(folder, filter="data")
            source_dir = next(folder.iterdir())
            destination = temp / f"wheel-{index}"
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "build",
                    "--wheel",
                    "--outdir",
                    str(destination),
                    str(source_dir),
                ],
                check=True,
                env=env,
            )
            wheels.append(next(destination.glob("*.whl")))
        assert digest(wheels[0]) == digest(wheels[1]), "wheel reproducibility failed"
        wheel = out / wheels[0].name
        wheel.write_bytes(wheels[0].read_bytes())
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist()
            assets = [
                "yaradec/service/001_initial.sql",
                "yaradec/service/dashboard.html",
                "yaradec/service/dashboard.js",
            ]
            assert all(name in names for name in assets)
            assert not any("build/phase10" in name or ".env" in name for name in names)
        clean = temp / "venv"
        venv.EnvBuilder(with_pip=True).create(clean)
        python = str(clean / "bin/python")
        subprocess.run([python, "-m", "pip", "install", "--no-deps", str(wheel)], check=True)
        clean_env = {key: value for key, value in env.items() if key != "PYTHONPATH"}
        versions = subprocess.run(
            [str(clean / "bin/yaradec"), "versions"],
            check=True,
            cwd=temp,
            env=clean_env,
            capture_output=True,
            text=True,
        )
        analysis = subprocess.run(
            [
                str(clean / "bin/yaradec"),
                "analyze",
                str(ROOT / "tests/fixtures/production_namespaced.yarc"),
                "--json",
                "-o",
                str(temp / "results"),
            ],
            check=True,
            cwd=temp,
            env=clean_env,
            capture_output=True,
            text=True,
        )
        result = json.loads(analysis.stdout)
        assert result["recoveries"][0]["status"] == "RECONSTRUCTED"
        report = {
            "version": "0.2.0",
            "source_date_epoch": EPOCH,
            "wheel_reproduced_from_two_clean_source_extractions": True,
            "sdist_metadata_normalized": True,
            "sdist_reproduced_twice": True,
            "clean_dependency_free_install": True,
            "packaged_service_assets": assets,
            "clean_cli_status": result["recoveries"][0]["status"],
            "files": {
                path.name: {"sha256": digest(path), "bytes": path.stat().st_size}
                for path in (normalized, wheel)
            },
            "versions": json.loads(versions.stdout),
            "published": False,
        }
        (out / "manifest.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
