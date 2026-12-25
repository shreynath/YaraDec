"""Deterministic offline local distribution, license/SBOM inventory and clean first-user check."""

import email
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
OUT = ROOT / "build/phase25"
KIT = OUT / "release"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args, cwd, env, timeout=240):
    r = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"{args!r}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def archive(root, path):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            info = zipfile.ZipInfo(str(p.relative_to(root)), (2026, 12, 4, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, p.read_bytes())


def main():
    env = {
        k: v for k, v in os.environ.items() if k != "PYTHONPATH" and not k.startswith("YARADEC_")
    }
    env.update(
        SOURCE_DATE_EPOCH="1796342400", PYTHONHASHSEED="0", PIP_DISABLE_PIP_VERSION_CHECK="1"
    )
    if KIT.exists():
        shutil.rmtree(KIT)
    KIT.mkdir()
    wheelhouse = KIT / "wheelhouse"
    wheelhouse.mkdir()
    for p in (ROOT / "build/phase24/wheelhouse").glob("*.whl"):
        if not p.name.startswith("yaradec"):
            shutil.copyfile(p, wheelhouse / p.name)
    with tempfile.TemporaryDirectory(prefix="yaradec-phase25-release-") as raw:
        work = Path(raw)
        hashes = {}
        for component, path in [("core", ROOT), ("crypto", ROOT / "packages/yaradec-crypto")]:
            built = []
            for index in range(2):
                dest = work / f"{component}-{index}"
                text = run(
                    [
                        str(ROOT / ".venv/bin/python"),
                        "-m",
                        "pip",
                        "wheel",
                        "--no-deps",
                        "-w",
                        str(dest),
                        str(path),
                    ],
                    work,
                    env,
                )
                (OUT / f"{component}-wheel-{index}.log").write_text(text)
                built.append(next(dest.glob("*.whl")))
            assert sha(built[0]) == sha(built[1])
            shutil.copyfile(built[0], wheelhouse / built[0].name)
            hashes[component] = {
                "file": built[0].name,
                "sha256": sha(built[0]),
                "reproducible": True,
            }
        # Source release: current implementation, controlled tests and product documentation only.
        source = work / "source"
        source.mkdir()
        for name in ("src", "tests", "packages/yaradec-crypto"):
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(
                ROOT / name,
                dest,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info", "build"),
            )
        for name in ("README.md", "pyproject.toml", "LICENSE"):
            shutil.copyfile(ROOT / name, source / name)
        (source / "docs").mkdir()
        for name in ("LOCAL_GUIDE.md", "PHASE25_PRODUCT_READINESS.md", "PAPER_DRAFT.md"):
            shutil.copyfile(ROOT / "docs" / name, source / "docs" / name)
        (source / "scripts").mkdir()
        (source / "native").mkdir()
        for p in (ROOT / "scripts").glob("phase25*.py"):
            shutil.copyfile(p, source / "scripts" / p.name)
        shutil.copyfile(
            ROOT / "native/phase25_aead_interop.c", source / "native/phase25_aead_interop.c"
        )
        srczip = KIT / "yaradec-0.5.0rc2-source.zip"
        archive(source, srczip)
        second = work / "source-second.zip"
        archive(source, second)
        assert sha(srczip) == sha(second)
        (KIT / "docs").mkdir()
        for name in ("LOCAL_GUIDE.md", "PHASE25_PRODUCT_READINESS.md", "PAPER_DRAFT.md"):
            shutil.copyfile(ROOT / "docs" / name, KIT / "docs" / name)
        shutil.copyfile(ROOT / "scripts/phase25_first_user.py", KIT / "first_user.py")
        shutil.copyfile(ROOT / "src/yaradec/data/capabilities.json", KIT / "capabilities.json")
        (KIT / "research").mkdir()
        for phase in ("phase23", "phase24"):
            p = ROOT / "build" / phase / f"yaradec-{phase}-replication.zip"
            shutil.copyfile(p, KIT / "research" / p.name)
        evidence = KIT / "evidence"
        evidence.mkdir()
        for name in ("crypto-tests.log", "ruff.log", "mypy.log", "security-audit.json"):
            shutil.copyfile(OUT / name, evidence / name)
        for folder in ("interop", "security", "toolchains", "regression", "model", "mutations"):
            shutil.copytree(
                OUT / folder,
                evidence / folder,
                ignore=shutil.ignore_patterns("aead-control", "*.pem"),
            )
        components = []
        inventory = []
        requirements = []
        for p in sorted(wheelhouse.glob("*.whl")):
            with zipfile.ZipFile(p) as z:
                metadata = email.message_from_bytes(
                    z.read(next(n for n in z.namelist() if n.endswith(".dist-info/METADATA")))
                )
                name, version = metadata["Name"], metadata["Version"]
                license_value = (
                    metadata.get("License-Expression") or metadata.get("License") or "NOASSERTION"
                )
                license_files = [
                    n
                    for n in z.namelist()
                    if ".dist-info/" in n
                    and any(x in n.lower() for x in ("license", "copying", "notice"))
                ]
                inventory.append(
                    {
                        "name": name,
                        "version": version,
                        "license": license_value,
                        "wheel": p.name,
                        "license_files": license_files,
                        "sha256": sha(p),
                    }
                )
                components.append(
                    {
                        "type": "library",
                        "name": name,
                        "version": version,
                        "purl": f"pkg:pypi/{name.lower()}@{version}",
                        "hashes": [{"alg": "SHA-256", "content": sha(p)}],
                        "properties": [{"name": "declared-license", "value": license_value}],
                    }
                )
                requirements.append(f"{name}=={version} --hash=sha256:{sha(p)}")
        (KIT / "sbom.cdx.json").write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": components,
                },
                indent=2,
            )
            + "\n"
        )
        (KIT / "license-inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
        (KIT / "requirements-hashed.txt").write_text("\n".join(requirements) + "\n")
        (KIT / "README.md").write_text("""# YaraDec 0.5.0rc2 — unpublished local release candidate

Start with docs/LOCAL_GUIDE.md. Core and SDK share one dependency-free wheel.
Optional cryptography is installed with yaradec[crypto]. No model weights are bundled.
This wheelhouse is qualified only on macOS arm64 / CPython 3.13.

For full offline replay, install requirements-hashed.txt with:

    python -m pip install --no-index --find-links wheelhouse -r requirements-hashed.txt
    python first_user.py --bin PATH_TO_VENV/bin --workspace NEW_DIRECTORY --evidence workflow.json

The versioned source ZIP contains controlled tests and the current implementation.
The research folder preserves prior benign replication bundles with their original scope.
These archives contain no third-party rule corpus, real user keys or model weights.
Historical attestations are evidence, not current permission; native execution is blocked
until an operator provisions valid trust and fresh environment-specific isolation evidence.
The final external release-check.json binds this archive without a circular hash.
No external users, publication approval or hosted-beta readiness are asserted.
""")
        files = {str(p.relative_to(KIT)): sha(p) for p in sorted(KIT.rglob("*")) if p.is_file()}
        assert not any("private.pem" in name or name.endswith(".safetensors") for name in files)
        (KIT / "manifest.json").write_text(
            json.dumps({"schema": "yaradec.release-manifest/v1", "files": files}, indent=2) + "\n"
        )
        archives = []
        for index in range(2):
            p = work / f"release-{index}.zip"
            archive(KIT, p)
            archives.append(p)
        assert sha(archives[0]) == sha(archives[1])
        dest = OUT / "yaradec-0.5.0rc2-offline-macos-arm64.zip"
        shutil.copyfile(archives[0], dest)
        extracted = work / "extracted"
        with zipfile.ZipFile(dest) as z:
            z.extractall(extracted)
        clean = work / "clean"
        venv.EnvBuilder(with_pip=True).create(clean)
        python = str(clean / "bin/python")
        offline = ["--no-index", "--find-links", str(extracted / "wheelhouse")]
        denied = ["sandbox-exec", "-p", "(version 1) (allow default) (deny network*)"]
        logs = run(
            [*denied, python, "-m", "pip", "install", *offline, "yaradec==0.5.0rc2"], work, env
        )
        run(
            [
                python,
                "-c",
                (
                    "import yaradec.sdk, importlib.util; assert importlib.util.find_s"
                    'pec("yaradec_crypto") is None; assert importlib.util.find_spec("'
                    'mlx") is None'
                ),
            ],
            work,
            env,
        )
        run(
            [
                *denied,
                str(clean / "bin/yaradec"),
                "demo",
                "--output-dir",
                str(work / "core-only-demo"),
            ],
            work,
            env,
        )
        run(
            [
                *denied,
                str(clean / "bin/yaradec"),
                "recover",
                str(work / "core-only-demo/demo.yarc"),
            ],
            work,
            env,
        )
        logs += run(
            [
                *denied,
                python,
                "-m",
                "pip",
                "install",
                *offline,
                "--require-hashes",
                "-r",
                str(extracted / "requirements-hashed.txt"),
            ],
            work,
            env,
        )
        (OUT / "clean-install.log").write_text(logs)
        dependency_check = run([*denied, python, "-m", "pip", "check"], work, env)
        (OUT / "dependency-check.log").write_text(dependency_check)
        denied = ["sandbox-exec", "-p", "(version 1) (allow default) (deny network*)"]
        output = run(
            [
                *denied,
                python,
                str(extracted / "first_user.py"),
                "--bin",
                str(clean / "bin"),
                "--workspace",
                str(work / "user-work"),
                "--evidence",
                str(OUT / "first-user.json"),
            ],
            work,
            env,
        )
        (OUT / "first-user.log").write_text(output)
        tests = work / "test-source"
        with zipfile.ZipFile(extracted / "yaradec-0.5.0rc2-source.zip") as z:
            z.extractall(tests)
        output = run(
            [*denied, python, "-m", "pytest", str(tests / "packages/yaradec-crypto/tests"), "-q"],
            work,
            env,
        )
        (OUT / "clean-crypto-tests.log").write_text(output)
        summary = {
            "schema": "yaradec.phase25-release-check/v1",
            "status": "PASS",
            "wheels": hashes,
            "archive": {"path": dest.name, "sha256": sha(dest)},
            "source": {"path": srczip.name, "sha256": sha(srczip)},
            "double_builds_identical": True,
            "core_without_crypto_or_model": "PASS",
            "offline_hashed_install": "PASS",
            "dependency_consistency": dependency_check.strip(),
            "first_user": "PASS",
            "clean_crypto_tests": output.strip().splitlines()[-1],
            "files": len(files) + 1,
            "platform": "macOS arm64 CPython3.13",
            "published": False,
            "native_execution": "BLOCKED_EXPIRED_TRUST",
            "limitations": [
                "No Windows or generic Linux qualification",
                "No unaffiliated replicator",
                "Model runtime/weights not bundled",
            ],
        }
        (OUT / "release-check.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
