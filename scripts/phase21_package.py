"""Build and test an unpublished, deterministic benign replication bundle."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase21"
KIT = OUT / "replication-kit"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args: list[str], *, cwd: Path, env: dict[str, str]) -> str:
    result = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"{args!r}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def main() -> None:
    baseline = json.loads((OUT / "baseline/manifest.json").read_text())
    (KIT / "baseline-criteria.json").write_text(json.dumps(baseline["criteria"], indent=2))
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "required": ["schema", "status", "records", "whole_artifact_equivalence"],
        "properties": {
            "schema": {"const": "yaradec.replication/v1"},
            "status": {"const": "PASS"},
            "whole_artifact_equivalence": {"const": "NOT_PROVEN"},
            "records": {
                "type": "array",
                "minItems": 4,
                "maxItems": 4,
                "items": {
                    "type": "object",
                    "required": ["fixture", "rules", "strings", "complete", "compiler"],
                    "properties": {
                        "rules": {"const": 4},
                        "complete": {"const": True},
                        "compiler": {"enum": ["PASS", "NOT_RUN"]},
                    },
                },
            },
        },
    }
    (KIT / "replication-result.schema.json").write_text(json.dumps(schema, indent=2))
    files = {
        p.relative_to(KIT).as_posix(): digest(p)
        for p in sorted(KIT.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts and p.name != "manifest.json"
    }
    for name in files:
        assert not any(s in name for s in ("private.pem", "api-token", "model.safetensors"))
    manifest = {
        "schema": "yaradec.replication-manifest/v1",
        "baseline_manifest_sha256": digest(OUT / "baseline/manifest.json"),
        "files": files,
    }
    (KIT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    names = sorted([*files, "manifest.json"])
    env = {**os.environ, "SOURCE_DATE_EPOCH": "1796169600", "PYTHONHASHSEED": "0"}
    env.pop("PYTHONPATH", None)
    with tempfile.TemporaryDirectory(prefix="yaradec-phase21-package-") as raw:
        work = Path(raw)
        archives = []
        wheels = []
        for index in range(2):
            archive = work / f"kit-{index}.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
                for name in names:
                    info = zipfile.ZipInfo(name, (2026, 12, 2, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = 0o644 << 16
                    z.writestr(info, (KIT / name).read_bytes())
            archives.append(archive)
            source = work / f"source-{index}"
            with zipfile.ZipFile(archive) as z:
                z.extractall(source)
            wheel_dir = work / f"wheel-{index}"
            log = run(
                [
                    str(ROOT / ".venv/bin/python"),
                    "-m",
                    "pip",
                    "wheel",
                    "--no-deps",
                    "--wheel-dir",
                    str(wheel_dir),
                    str(source),
                ],
                cwd=work,
                env=env,
            )
            (OUT / f"wheel-build-{index}.log").write_text(log)
            wheels.append(next(wheel_dir.glob("*.whl")))
        assert digest(archives[0]) == digest(archives[1])
        assert digest(wheels[0]) == digest(wheels[1])
        destination = OUT / "yaradec-phase21-replication.zip"
        shutil.copyfile(archives[0], destination)
        wheel = OUT / wheels[0].name
        shutil.copyfile(wheels[0], wheel)
        clean = work / "clean"
        venv.EnvBuilder(with_pip=True).create(clean)
        python = str(clean / "bin/python")
        install = run([python, "-m", "pip", "install", "--no-deps", str(wheel)], cwd=work, env=env)
        (OUT / "clean-install.log").write_text(install)
        extracted = work / "source-0"
        static = run(
            [python, str(extracted / "reproduce.py"), "--output", str(work / "static")],
            cwd=work,
            env=env,
        )
        exact = run(
            [
                python,
                str(extracted / "reproduce.py"),
                "--compiler-checks",
                "--output",
                str(work / "exact"),
            ],
            cwd=work,
            env=env,
        )
        cli = run(
            [
                str(clean / "bin/yaradec"),
                "recover",
                str(extracted / "fixtures/supported_subset-4.5.8.yarc"),
            ],
            cwd=work,
            env=env,
        )
        expected = json.loads((extracted / "expected.json").read_text())
        assert (
            hashlib.sha256(cli.encode()).hexdigest()
            == (expected["supported_subset-4.5.8"]["source_sha256"])
        )
        import jsonschema

        for name in ("static", "exact"):
            result = json.loads((work / name / "result.json").read_text())
            jsonschema.validate(result, schema)
            (OUT / f"clean-{name}-result.json").write_text(json.dumps(result, indent=2))
        summary = {
            "schema": "yaradec.phase21-package-check/v1",
            "status": "PASS",
            "archive": {"path": destination.name, "sha256": digest(destination)},
            "wheel": {"path": wheel.name, "sha256": digest(wheel)},
            "archive_builds_identical": True,
            "wheel_builds_identical": True,
            "files": len(names),
            "clean_install": "PASS",
            "clean_static": static,
            "clean_exact": exact,
            "installed_cli_source_hash_verified": True,
            "output_schema_validation": "PASS",
            "published": False,
            "limits": [
                "benign controls only",
                "same host, no unaffiliated replication",
                "container rebuilds not byte-reproducibly pinned",
            ],
        }
        (OUT / "package-check.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
