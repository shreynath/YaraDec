"""Build deterministic optional wheels and an offline benign reproduction archive."""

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
OUT = ROOT / "build/phase24"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, cwd, env, timeout=180):
    result = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{args!r}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def main():
    env = {**os.environ, "SOURCE_DATE_EPOCH": "1796342400", "PYTHONHASHSEED": "0"}
    env.pop("PYTHONPATH", None)
    with tempfile.TemporaryDirectory(prefix="yaradec-phase24-package-") as raw:
        work = Path(raw)
        builds = []
        for index in range(2):
            dest = work / f"wheel-{index}"
            log = run(
                [
                    str(ROOT / ".venv/bin/python"),
                    "-m",
                    "pip",
                    "wheel",
                    "--no-deps",
                    "-w",
                    str(dest),
                    str(ROOT / "packages/yaradec-crypto"),
                ],
                work,
                env,
            )
            (OUT / f"wheel-build-{index}.log").write_text(log)
            builds.append(next(dest.glob("*.whl")))
        assert digest(builds[0]) == digest(builds[1])
        wheel = OUT / "wheelhouse" / builds[0].name
        shutil.copyfile(builds[0], wheel)
        base = ROOT / "build/phase23/yaradec-0.5.0rc1-py3-none-any.whl"
        # Current original implementation is byte-identical to the preserved base wheel.
        with zipfile.ZipFile(base) as z:
            for source in (ROOT / "src/yaradec").rglob("*.py"):
                assert source.read_bytes() == z.read(str(source.relative_to(ROOT / "src")))
        shutil.copyfile(base, OUT / "wheelhouse" / base.name)
        kit = OUT / "replication-kit"
        if kit.exists():
            shutil.rmtree(kit)
        kit.mkdir()
        shutil.copytree(
            ROOT / "packages/yaradec-crypto",
            kit / "crypto",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info", "build"),
        )
        shutil.copytree(OUT / "wheelhouse", kit / "wheelhouse")
        (kit / "scripts").mkdir()
        for path in (ROOT / "scripts").glob("phase24*.py"):
            shutil.copyfile(path, kit / "scripts" / path.name)
        (kit / "docs").mkdir()
        for name in ("PHASE24_CRYPTOGRAPHIC_ANALYSIS.md", "PAPER_DRAFT.md"):
            shutil.copyfile(ROOT / "docs" / name, kit / "docs" / name)
        shutil.copyfile(
            OUT / "claim-evidence-map-prepackage.json", kit / "claim-evidence-map-prepackage.json"
        )
        (kit / "fixtures").mkdir()
        shutil.copyfile(
            ROOT / "build/phase23/replication-kit/fixtures/supported_subset-4.5.8.yarc",
            kit / "fixtures/supported_subset-4.5.8.yarc",
        )
        for name in (
            "format-support.json",
            "crypto-tests.log",
            "rsa-interoperability.json",
            "yara-integration.json",
            "ruff.log",
            "mypy.log",
            "crypto-mypy.log",
        ):
            shutil.copyfile(OUT / name, kit / name)
        for folder in ("security", "regression"):
            shutil.copytree(OUT / folder, kit / folder)
        model = kit / "model-evidence"
        model.mkdir()
        for path in (OUT / "model").rglob("*"):
            if (
                not path.is_file()
                or "Qwen2.5-Coder-7B-Instruct-4bit" in path.parts
                or path.suffix not in {".json", ".jsonl", ".py", ".txt", ".log"}
            ):
                continue
            dest = model / path.relative_to(OUT / "model")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
        (kit / "README.md").write_text("""# Phase24 offline replication (unpublished)

The wheelhouse is for Python 3.13 on macOS arm64. Other platforms need their own
compatible dependency wheels. No model weights or private keys are included.

Create a clean virtual environment, then install without network:

    python3 -m venv .venv
    .venv/bin/pip install --no-index --find-links wheelhouse yaradec==0.5.0rc1
    .venv/bin/yaradec recover fixtures/supported_subset-4.5.8.yarc
    .venv/bin/pip install --no-index --find-links wheelhouse yaradec-crypto==0.1.0 pytest==9.2.0
    .venv/bin/python -m pytest crypto/tests -q
    .venv/bin/python scripts/phase24_demo.py --output NEW_DEMO_DIRECTORY

The demo creates a disposable TEST-ONLY private key locally, mode 0600. It must never
protect real secrets. Use the package README for the authorized CLI invocation.
Saved model outputs are evidence, not fresh inference. Re-running inference requires
separately acquired hash-matching model files and MLX. Historical native attestations
are not authorization for your host. The source scripts retain workspace evidence
paths; only the portable commands above are standalone replication entry points.
See docs/PHASE24_CRYPTOGRAPHIC_ANALYSIS.md for limitations and the external final map.
""")
        files = {str(p.relative_to(kit)): digest(p) for p in sorted(kit.rglob("*")) if p.is_file()}
        assert not any("private.pem" in p or p.endswith(".safetensors") for p in files)
        for name in files:
            if name.endswith((".json", ".jsonl", ".log")):
                assert b"-----BEGIN PRIVATE KEY-----" not in (kit / name).read_bytes(), name
        (kit / "manifest.json").write_text(
            json.dumps({"schema": "yaradec.phase24-package/v1", "files": files}, indent=2) + "\n"
        )
        archives = []
        for index in range(2):
            path = work / f"archive-{index}.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
                for p in sorted(kit.rglob("*")):
                    if not p.is_file():
                        continue
                    info = zipfile.ZipInfo(str(p.relative_to(kit)), (2026, 12, 4, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = 0o644 << 16
                    z.writestr(info, p.read_bytes())
            archives.append(path)
        assert digest(archives[0]) == digest(archives[1])
        destination = OUT / "yaradec-phase24-replication.zip"
        shutil.copyfile(archives[0], destination)
        extracted = work / "extracted"
        with zipfile.ZipFile(destination) as z:
            z.extractall(extracted)
        clean = work / "clean"
        venv.EnvBuilder(with_pip=True).create(clean)
        python = str(clean / "bin/python")
        common = [
            python,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            str(extracted / "wheelhouse"),
        ]
        install = run(common + ["yaradec==0.5.0rc1"], work, env)
        run(
            [
                python,
                "-c",
                'import importlib.util; assert importlib.util.find_spec("yaradec_crypto") is None',
            ],
            work,
            env,
        )
        source = run(
            [
                str(clean / "bin/yaradec"),
                "recover",
                str(extracted / "fixtures/supported_subset-4.5.8.yarc"),
            ],
            work,
            env,
        )
        expected = json.loads((ROOT / "build/phase23/replication-kit/expected.json").read_text())
        assert (
            hashlib.sha256(source.encode()).hexdigest()
            == expected["supported_subset-4.5.8"]["source_sha256"]
        )
        install += run(common + ["yaradec-crypto==0.1.0", "pytest==9.2.0"], work, env)
        (OUT / "clean-install.log").write_text(install)
        command = [
            "sandbox-exec",
            "-p",
            "(version 1) (allow default) (deny network*)",
            python,
            "-m",
            "pytest",
            str(extracted / "crypto/tests"),
            "-q",
        ]
        tests = run(command, work, env)
        (OUT / "clean-crypto-tests.log").write_text(tests)
        demo = work / "demo"
        run([python, str(extracted / "scripts/phase24_demo.py"), "--output", str(demo)], work, env)
        result = run(
            [
                str(clean / "bin/yaradec-crypto"),
                "decrypt",
                str(demo / "hybrid.json"),
                "--key-file",
                str(demo / "TEST-ONLY-private.pem"),
                "--authorize",
                "--output",
                str(demo / "decrypted"),
            ],
            work,
            env,
        )
        assert (demo / "decrypted").read_bytes() == (demo / "expected-BENIGN.txt").read_bytes()
        assert json.loads(result)["authenticated"]
        summary = {
            "schema": "yaradec.phase24-clean-package/v1",
            "status": "PASS",
            "base_without_crypto": "PASS",
            "offline_install": "PASS",
            "offline_crypto_tests": tests.strip().splitlines()[-1],
            "installed_cli_rsa2048_hybrid": "PASS",
            "private_keys_distributed": False,
            "published": False,
            "wheel_builds_identical": True,
            "archive_builds_identical": True,
            "files": len(files) + 1,
            "archive": {"path": destination.name, "sha256": digest(destination)},
            "wheel": {"path": wheel.name, "sha256": digest(wheel)},
            "scope": "Same-host clean replication, not an independent external evaluation",
        }
        (OUT / "package-check.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
