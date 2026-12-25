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
OUT = ROOT / "build/phase23"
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
    with tempfile.TemporaryDirectory(prefix="yaradec-phase23-package-") as raw:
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
        destination = OUT / "yaradec-phase23-replication.zip"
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
        legacy_output = work / "legacy-cli"
        run(
            [
                str(clean / "bin/yaradec"),
                "legacy-recover",
                str(extracted / "fixtures/legacy/boolean.yarc"),
                "--output-dir",
                str(legacy_output),
            ],
            cwd=work,
            env=env,
        )
        legacy_manifest = json.loads((legacy_output / "manifest.json").read_text())
        assert legacy_manifest["source_complete"]
        assert legacy_manifest["exact_validation"] == "NOT_RUN"
        summary = {
            "schema": "yaradec.phase23-package-check/v1",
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
            "installed_cli_legacy_recovery": "PASS",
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
        ROOT / "build/phase22/replication-kit",
        KIT,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )
    shutil.rmtree(KIT / "src")
    shutil.copytree(
        ROOT / "src",
        KIT / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )
    for path in (ROOT / "scripts").glob("phase23*.py"):
        shutil.copyfile(path, KIT / "scripts" / path.name)
    shutil.copyfile(ROOT / "scripts/phase23_replicate_checks.py", KIT / "phase23_checks.py")
    shutil.copyfile(ROOT / "scripts/phase19_nscompile.c", KIT / "scripts/phase19_nscompile.c")
    shutil.copyfile(
        ROOT / "scripts/phase12_sandbox_tests.py", KIT / "scripts/phase23_sandbox_tests.py"
    )
    for path in (ROOT / "tests").glob("test_phase23*.py"):
        shutil.copyfile(path, KIT / "tests" / path.name)
    shutil.copytree(ROOT / "tests/fixtures/phase23", KIT / "tests/fixtures/phase23")
    for part in ("legacy", "imports"):
        dest = KIT / "fixtures" / part
        dest.mkdir(exist_ok=True)
        source = OUT / part / "fixtures"
        for path in source.iterdir():
            if path.suffix in (".yarc", ".yar", ".tsv", ".json"):
                shutil.copyfile(path, dest / path.name)
    model = KIT / "model-phase23"
    model.mkdir()
    for name in (
        "protocol.json",
        "heldout.jsonl",
        "validation.jsonl",
        "evaluation.json",
        "diagnostic-identity.json",
        "diagnostic-ablation.jsonl",
        "constrained-smoke.json",
        "failure-taxonomy.json",
        "inference-completion.json",
    ):
        shutil.copyfile(OUT / "model" / name, model / name)
    for name in ("outputs", "compiled-witnesses", "compiled-proposals", "frozen-code"):
        shutil.copytree(OUT / "model" / name, model / name)
    attestation = KIT / "attestation-phase23"
    attestation.mkdir()
    shutil.copytree(OUT / "imports/signed-probe", attestation / "module-probe")
    shutil.copytree(OUT / "legacy/signed-runtime", attestation / "legacy-runtime")
    shutil.copyfile(OUT / "security/current-trust.json", attestation / "current-trust-record.json")
    evidence = KIT / "phase23-evidence"
    evidence.mkdir()
    for part, names in {
        "imports": ["runtime-results.json", "disposition.json", "sequence-summary.json"],
        "legacy": [
            "format-specification.json",
            "layout-toolchain-final.txt",
            "minimal-reproducer.json",
            "upstream-ptrace.log",
            "upstream-volume.log",
            "upstream-volume-default.log",
            "fixture-independent-comparison.json",
            "runtime-results.json",
        ],
        "generalization": ["search.json", "forge-archive-inventory.json"],
    }.items():
        dest = evidence / part
        dest.mkdir()
        for name in names:
            shutil.copyfile(OUT / part / name, dest / name)
    (KIT / "native").mkdir(exist_ok=True)
    for path in (ROOT / "native").glob("*.c"):
        shutil.copyfile(path, KIT / "native" / path.name)
    shutil.copyfile(
        ROOT / "build/phase22/legacy/Dockerfile.4.2.0", KIT / "docker/Dockerfile.yara-4.2.0"
    )
    shutil.copyfile(OUT / "legacy/Dockerfile", KIT / "docker/Dockerfile.native-4.2.0")
    shutil.copyfile(OUT / "imports/Dockerfile", KIT / "docker/Dockerfile.module-probe")
    for name in ("PAPER_DRAFT.md", "PHASE23_RESEARCH_COMPLETION.md"):
        shutil.copyfile(ROOT / "docs" / name, KIT / "docs" / name)
    shutil.copyfile(
        OUT / "claim-evidence-map-prepackage.json", KIT / "claim-evidence-map-phase23.json"
    )
    path = KIT / "reproduce.py"
    text = path.read_text()
    text = text.replace(
        '    (out / "result.json").write_text',
        "    from phase23_checks import run as phase23_checks\n"
        '    result["phase23"] = phase23_checks(ROOT, out, args.compiler_checks)\n'
        '    (out / "result.json").write_text',
    )
    path.write_text(text)
    (KIT / "README.md").write_text("""# Phase23 benign replication kit

Unpublished. No third-party corpus/recovered source, model weights or private key is included.
Python 3.11+ and OpenSSL are needed. Run `python3 reproduce.py --output NEW_DIRECTORY`.
The static replay checks modern/legacy controls, import sequences, external-default and
mutation controls, saved model outputs, token-language boundaries and public signatures.

For exact checks, prepare pinned images yaradec-yara:4.5.2, yaradec-yara:4.5.8 and
 yaradec-yara:4.2.0-phase22, then add `--compiler-checks`. The new legacy checks compile
benign source only; no acquired legacy arena is native-loaded. Existing modern checks
use the project's benign fixtures. The 4.2.0 complete upstream suite needs disk-backed
storage: its historical process-scan test fails on overlay storage. See evidence logs.

`yaradec legacy-recover INPUT --output-dir NEW_DIRECTORY` writes explicit namespace
files, external defaults and unsupported outcomes; rendering is not exact validation.
The modern parser does not silently accept historical formats.

Phase23 native observations are saved evidence, not freshly reproduced native results.
Their signatures do not authorize your host, another image, or execution after expiry.
Fresh native validation needs a current, host-specific accepted runsc attestation.

The local model replay uses frozen outputs, not fresh MLX inference. Optional fresh
inference requires the exact separately retained base/adapter and MLX versions; the
scripts and frozen protocol record paths, hashes and generation settings. No weights
are distributed. The real token masker is in yaradec.reconstruction.constrained.
It enforces syntax, not semantic correctness. Deterministic analysis wins this benchmark.

The internal claim map precedes packaging. The external final map adds the ZIP digest;
this avoids a circular hash. Full research evidence referenced by the map is not all
redistributed here. Read docs/PHASE23_RESEARCH_COMPLETION.md for scopes and limitations.
The package is tested locally, not by an unaffiliated replicator. No publication or
hosted-beta approval is implied; project owner/license notice review remains outstanding.
""")


if __name__ == "__main__":
    prepare()
    main()
