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
OUT = ROOT / "build/phase22"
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
    (KIT / "baseline-criteria.json").write_text(json.dumps(baseline["policy"], indent=2))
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
    with tempfile.TemporaryDirectory(prefix="yaradec-phase22-package-") as raw:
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
        destination = OUT / "yaradec-phase22-replication.zip"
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
        cli_claims = run(
            [
                str(clean / "bin/yaradec"),
                "compare-artifacts",
                str(extracted / "fixtures/externals/4.5.2-integer-left.yarc"),
                str(extracted / "fixtures/externals/4.5.2-integer-right.yarc"),
            ],
            cwd=work,
            env=env,
        )
        assert (
            json.loads(cli_claims)["environment"]["external_defaults"]["status"]
            == "EXTERNAL_DEFAULTS_DIFFER"
        )
        summary = {
            "schema": "yaradec.phase22-package-check/v1",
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
            "installed_cli_environment_counterexample": "PASS",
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


def prepare() -> None:
    if KIT.exists():
        shutil.rmtree(KIT)
    shutil.copytree(
        ROOT / "build/phase21/replication-kit",
        KIT,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )
    shutil.rmtree(KIT / "src")
    shutil.copytree(
        ROOT / "src",
        KIT / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )
    for name in (
        "phase12_sandbox_tests.py",
        "phase14_attest.py",
        "phase22_legacy_static.py",
        "phase22_external_scan.c",
    ):
        shutil.copyfile(ROOT / "scripts" / name, KIT / "scripts" / name)
    shutil.copyfile(ROOT / "scripts/phase22_replicate_checks.py", KIT / "phase22_checks.py")
    for test in (ROOT / "tests").glob("test_phase22*.py"):
        shutil.copyfile(test, KIT / "tests" / test.name)
    shutil.copytree(
        ROOT / "tests/fixtures/phase22", KIT / "tests/fixtures/phase22", dirs_exist_ok=True
    )
    external = KIT / "fixtures/externals"
    external.mkdir()
    for path in (OUT / "external-controls").glob("*.yarc"):
        shutil.copyfile(path, external / path.name)
    for version in ("4.5.2", "4.5.8"):
        dest = KIT / "fixtures/mutations" / version
        dest.mkdir(parents=True)
        for path in (OUT / "mutations" / version).glob("*.yarc"):
            shutil.copyfile(path, dest / path.name)
    model = KIT / "model-controls"
    model.mkdir()
    for name in (
        "protocol.json",
        "heldout.jsonl",
        "validation.jsonl",
        "split-overlap-audit.json",
        "base-outputs.jsonl",
        "adapter-outputs.jsonl",
    ):
        shutil.copyfile(OUT / "model" / name, model / name)
    shutil.copytree(OUT / "sandbox/final", KIT / "attestation")
    (KIT / "schemas").mkdir(exist_ok=True)
    for name in ("model-proposal-v1.json", "artifact-claims-v2.json"):
        shutil.copyfile(ROOT / "schemas" / name, KIT / "schemas" / name)
    (KIT / "docs").mkdir(exist_ok=True)
    for name in ("PAPER_DRAFT.md", "PHASE22_VERIFICATION_INTEGRITY.md"):
        shutil.copyfile(ROOT / "docs" / name, KIT / "docs" / name)
    path = KIT / "reproduce.py"
    text = path.read_text().replace(
        '    (out / "result.json").write_text',
        "    from phase22_checks import run as phase22_checks\n"
        '    result["phase22"] = phase22_checks(ROOT, out, args.compiler_checks)\n'
        '    (out / "result.json").write_text',
    )
    path.write_text(text)
    (KIT / "README.md").write_text("""# YaraDec Phase 22 benign replication kit

Unpublished local artifact. Python 3.11+ and OpenSSL are required. No third-party rule
corpus, recovered third-party source, model weights, credentials or private key is included.

Run `python3 reproduce.py --output /tmp/yaradec-p22-static` from this directory.
Use a new output directory. This verifies hashes and four complete benign fixtures,
replays eight default/environment counterexamples and namespace checks, fourteen raw
mutations, strict saved-model-output/schema/abstention checks, and both public signatures
plus tamper rejection. A valid historical signature does not authorize the current host.

For exact compilation and finite benign runtime checks, prepare the pinned Docker images
using docker/Dockerfile.yara-4.5.2 and docker/Dockerfile.yara-4.5.8, then run
`python3 reproduce.py --compiler-checks --output /tmp/yaradec-p22-exact`.
Expected: sixteen original/recompiled rule instances, sixteen paired sample scans,
and eight reproduced external-default behavior counterexamples. Image Git HEAD and
compiler versions are checked. Evaluation containers have no network. Rebuilding images
requires network; OS/apt versions are not fully pinned for byte-identical image rebuilds.

The new verifier CLI is `yaradec compare-artifacts LEFT RIGHT --output claims.json`.
Without explicit left/right configurations environment compatibility is not established.
Rule-body exact does not mean artifact equivalence; universal acceptance stays inconclusive.

Optional directed tests: install requirements-lock.txt and run
`python3 -m pytest tests/test_phase20_diff.py tests/test_phase20_1.py tests/test_phase22*.py`.
Host yara-python fixtures are distinct from the exact compiler experiment above.

model-controls contains the frozen prompts, original outputs and disclosed overlap exclusion.
This is saved-output replay, not fresh MLX inference or independent model replication.
The strict base and adapter outputs are all rejected; deterministic baselines correctly
abstain on 23 negatives and produce eight supported positive structures.

attestation contains public evidence only. Fresh execution requires the established
current-boot host/image/runtime/policy trust verification on an authorized runsc host.
Never load separately acquired artifacts in host libyara or ordinary Docker.

external-acquisition.json supplies publisher URLs/hashes and licensing restrictions.
The former case-study procedure file is historical Phase21 guidance; current scopes and
limitations are in docs/PHASE22_VERIFICATION_INTEGRITY.md and docs/PAPER_DRAFT.md.
No production v19 recovery, whole-artifact equivalence or qualified production holdout
is claimed. MIT project metadata has no root license notice; owner notice/rights review
is still needed before public distribution. Nothing has been published.
""")


if __name__ == "__main__":
    prepare()
    main()
