"""Build twice from isolated source copies, then qualify the installed offline release.

Requires CPython 3.13/macOS ARM64, the preserved Phase25 wheelhouse and Phase26
pinned build wheels. No downloads or network access are allowed during builds/tests.
"""

import email
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase26/final"
KIT = OUT / "release"
DENIED = ["sandbox-exec", "-p", "(version 1) (allow default) (deny network*)"]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def archive(root, path):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(root.rglob("*")):
            if p.is_file():
                assert not p.is_symlink(), p
                info = zipfile.ZipInfo(p.relative_to(root).as_posix(), (2026, 12, 4, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                z.writestr(info, p.read_bytes())


def source_copy(dest):
    dest.mkdir()
    for name in (
        "src",
        "tests",
        "packages/yaradec-crypto",
        "scripts",
        "native",
        "schemas",
        "docs",
        "configs",
        "deploy",
        "research",
    ):
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            ROOT / name,
            target,
            ignore=shutil.ignore_patterns(
                "__pycache__",
                "*.pyc",
                "*.egg-info",
                "build",
                ".DS_Store",
                ".pytest_cache",
                ".mypy_cache",
                ".ruff_cache",
            ),
        )
    for name in (
        "README.md",
        "LICENSE",
        "MANIFEST.in",
        "pyproject.toml",
        "requirements-lock.txt",
        "requirements-production-lock.txt",
    ):
        shutil.copyfile(ROOT / name, dest / name)


def main():
    assert platform.system() == "Darwin" and platform.machine() == "arm64"
    assert not KIT.exists(), "Preserve prior results; move them before a new build."
    KIT.mkdir(parents=True)
    wheelhouse = KIT / "wheelhouse"
    wheelhouse.mkdir()
    for p in (ROOT / "build/phase25/release/wheelhouse").glob("*.whl"):
        if not p.name.startswith("yaradec"):
            shutil.copyfile(p, wheelhouse / p.name)
    buildhouse = KIT / "build-wheels"
    buildhouse.mkdir()
    for name in (
        "pip-26.3-py3-none-any.whl",
        "setuptools-84.2.1-py3-none-any.whl",
        "wheel-0.48.0-py3-none-any.whl",
        "packaging-26.4-py3-none-any.whl",
    ):
        shutil.copyfile(ROOT / "build/phase26/build-deps" / name, buildhouse / name)
    commands = []
    with tempfile.TemporaryDirectory(prefix="yaradec-phase26-") as raw:
        work = Path(raw)
        (work / "home").mkdir()
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
            "HOME": str(work / "home"),
            "TMPDIR": str(work),
            "LANG": "en_US.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_NO_CACHE_DIR": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "SOURCE_DATE_EPOCH": "1796342400",
            "PYTHONHASHSEED": "0",
        }

        def run(label, args, timeout=240):
            result = subprocess.run(
                DENIED + list(map(str, args)),
                cwd=work,
                env=env,
                text=True,
                capture_output=True,
                timeout=timeout,
            )
            (OUT / (label + ".log")).write_text(result.stdout + result.stderr)
            commands.append(
                {
                    "step": label,
                    "argv": [
                        str(a).replace(str(work), "$WORK") for a in DENIED + list(map(str, args))
                    ],
                    "exit": result.returncode,
                }
            )
            save(OUT / "commands.json", commands)
            assert result.returncode == 0, (label, result.stdout, result.stderr)
            return result.stdout

        builds = []
        for index in range(2):
            source = work / f"source-{index}"
            source_copy(source)
            buildenv = work / f"build-{index}"
            venv.EnvBuilder(with_pip=True).create(buildenv)
            python = buildenv / "bin/python"
            run(
                f"build-tools-{index}",
                [
                    python,
                    "-m",
                    "pip",
                    "install",
                    "--no-index",
                    "--find-links",
                    buildhouse,
                    "pip==26.3",
                    "setuptools==84.2.1",
                    "wheel==0.48.0",
                ],
            )
            dest = work / f"wheels-{index}"
            dest.mkdir()
            for label, component in (
                ("core", source),
                ("crypto", source / "packages/yaradec-crypto"),
            ):
                run(
                    f"{label}-wheel-{index}",
                    [
                        python,
                        "-m",
                        "pip",
                        "wheel",
                        "--no-index",
                        "--no-build-isolation",
                        "--no-deps",
                        "--wheel-dir",
                        dest,
                        component,
                    ],
                )
            builds.append({p.name: sha(p) for p in dest.glob("*.whl")})
            if index == 0:
                for p in dest.glob("*.whl"):
                    shutil.copyfile(p, wheelhouse / p.name)
        assert builds[0] == builds[1], builds
        # A fresh source copy excludes generated build metadata.
        source = work / "source-export"
        source_copy(source)
        archive(source, KIT / "source.zip")
        archive(source, work / "source-second.zip")
        assert sha(KIT / "source.zip") == sha(work / "source-second.zip")
        shutil.copyfile(ROOT / "scripts/phase26_first_user.py", KIT / "first_user.py")
        shutil.copyfile(ROOT / "scripts/verify_release.py", KIT / "verify_release.py")
        (KIT / "docs").mkdir()
        for name in (
            "LOCAL_GUIDE.md",
            "PHASE26_RELEASE_QUALIFICATION.md",
            "MACOS_DISTRIBUTION.md",
            "PHASE26_PILOT.md",
        ):
            shutil.copyfile(ROOT / "docs" / name, KIT / "docs" / name)
        inventory, components = [], []
        for folder in (wheelhouse, buildhouse):
            requirements = []
            for p in sorted(folder.glob("*.whl")):
                with zipfile.ZipFile(p) as z:
                    metadata = email.message_from_bytes(
                        z.read(next(n for n in z.namelist() if n.endswith(".dist-info/METADATA")))
                    )
                    name, version = metadata["Name"], metadata["Version"]
                    license_value = (
                        metadata.get("License-Expression")
                        or metadata.get("License")
                        or "NOASSERTION"
                    )
                    notices = [
                        n
                        for n in z.namelist()
                        if ".dist-info/" in n
                        and any(s in n.lower() for s in ("license", "copying", "notice"))
                    ]
                    inventory.append(
                        {
                            "name": name,
                            "version": version,
                            "license": license_value,
                            "notices": notices,
                            "file": str(p.relative_to(KIT)),
                            "sha256": sha(p),
                            "requires": metadata.get_all("Requires-Dist", []),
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
            (folder / "requirements.txt").write_text("\n".join(requirements) + "\n")
        save(KIT / "license-inventory.json", inventory)
        save(
            KIT / "sbom.cdx.json",
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": components,
            },
        )
        (KIT / "README.md").write_text(
            "# YaraDec 0.5.0rc3 — unpublished macOS ARM64 / CPython 3.13 candidate\n\n"
            "Read docs/LOCAL_GUIDE.md. Verify an independently supplied archive hash before "
            "extraction. No Python interpreter, model weights, Linux runtime, credentials, "
            "or historical research archives are bundled. source.zip includes project-authored "
            "tests and research controls. Historical evidence remains in the original workspace.\n"
        )
        save(
            KIT / "manifest.json",
            {
                "schema": "yaradec.release-manifest/v1",
                "files": {
                    str(p.relative_to(KIT)): sha(p) for p in sorted(KIT.rglob("*")) if p.is_file()
                },
            },
        )
        dest = OUT / "yaradec-0.5.0rc3-offline-macos-arm64.zip"
        archive(KIT, dest)
        archive(KIT, work / "second.zip")
        assert sha(dest) == sha(work / "second.zip")
        # Import the verifier without installing development source into the clean venv.
        from scripts.verify_release import extract

        extracted = work / "extracted"
        integrity = extract(dest, extracted, sha(dest))
        clean = work / "clean"
        venv.EnvBuilder(with_pip=True).create(clean)
        python = clean / "bin/python"
        run(
            "install-tools",
            [
                python,
                "-m",
                "pip",
                "install",
                "--no-index",
                "--require-hashes",
                "--find-links",
                extracted / "build-wheels",
                "-r",
                extracted / "build-wheels/requirements.txt",
            ],
        )
        core = next((extracted / "wheelhouse").glob("yaradec-*.whl"))
        run("install-core", [python, "-m", "pip", "install", "--no-index", "--no-deps", core])
        run(
            "core-only-sdk",
            [
                python,
                "-I",
                "-c",
                "import yaradec.sdk,importlib.util; "
                "assert importlib.util.find_spec('yaradec_crypto') is None; "
                "assert importlib.util.find_spec('mlx') is None",
            ],
        )
        run(
            "install-optional",
            [
                python,
                "-m",
                "pip",
                "install",
                "--no-index",
                "--require-hashes",
                "--find-links",
                extracted / "wheelhouse",
                "-r",
                extracted / "wheelhouse/requirements.txt",
            ],
        )
        run("dependency-check", [python, "-m", "pip", "check"])
        run(
            "first-user",
            [
                python,
                extracted / "first_user.py",
                "--bin",
                clean / "bin",
                "--workspace",
                work / "demo",
                "--evidence",
                OUT / "first-user.json",
            ],
        )
        # Only tests are copied. Imported yaradec modules must come from installed wheels.
        shutil.copytree(source / "packages/yaradec-crypto/tests", work / "crypto-tests")
        run("installed-crypto-tests", [python, "-m", "pytest", work / "crypto-tests", "-q"])
        shutil.copytree(source / "scripts", work / "scripts")
        shutil.copyfile(source / "tests/test_phase26_release.py", work / "test_release.py")
        run("installed-sdk-tests", [python, "-m", "pytest", work / "test_release.py", "-q"])
        installed = []
        for p in sorted(clean.rglob("*")):
            if p.is_symlink():
                installed.append(
                    {
                        "path": str(p.relative_to(clean)),
                        "symlink": os.readlink(p),
                        "note": "venv interpreter link to prerequisite Python",
                    }
                )
            elif p.is_file():
                installed.append(
                    {
                        "path": str(p.relative_to(clean)),
                        "bytes": p.stat().st_size,
                        "sha256": sha(p),
                        "mode": oct(p.stat().st_mode & 0o777),
                    }
                )
        save(OUT / "installed-files.json", installed)
        run("uninstall", [python, "-m", "pip", "uninstall", "-y", "yaradec", "yaradec-crypto"])
        run(
            "uninstall-check",
            [
                python,
                "-I",
                "-c",
                "import importlib.util; assert importlib.util.find_spec('yaradec') is None; "
                "assert importlib.util.find_spec('yaradec_crypto') is None",
            ],
        )
        summary = {
            "status": "PASS",
            "wheels": builds,
            "source_sha256": sha(KIT / "source.zip"),
            "archive": dest.name,
            "archive_sha256": sha(dest),
            "bytes": dest.stat().st_size,
            "integrity": integrity,
            "build_scope": "two separate source copies and venvs on same host",
            "install_scope": "fresh venv, empty HOME, no user site/cache/config; OS network denial",
            "platform": platform.platform(),
            "python": platform.python_version(),
            "independent_external_user": False,
            "published": False,
        }
    summary["temporary_environments_removed"] = not work.exists()
    save(OUT / "release-check.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
