"""Bind the completed local release to scoped claims and independently check every hash."""

import hashlib
import io
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase25"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load(name):
    return json.loads((OUT / name).read_text())


def binding(name):
    path = ROOT / name
    return {"path": name, "sha256": digest(path.read_bytes())}


def main():
    release = load("release-check.json")
    assert release["status"] == "PASS" and release["double_builds_identical"]
    assert release["dependency_consistency"] == "No broken requirements found."
    assert load("first-user.json")["status"] == "PASS"
    assert load("security-audit.json")["all_historical_bytes_preserved"]
    assert load("security-audit.json")["http_sdk_classes_unchanged"]
    assert "330 passed" in (OUT / "regression/full-pytest.log").read_text()
    assert "9 passed" in (OUT / "regression/nine-integration.log").read_text()
    assert "108 passed" in (OUT / "crypto-tests.log").read_text()
    assert "108 passed" in (OUT / "clean-crypto-tests.log").read_text()
    assert (OUT / "ruff.log").read_text().strip() == "All checks passed!"
    assert "Success:" in (OUT / "mypy.log").read_text()
    assert all(r["returncode"] == 0 for r in load("toolchains/results.json"))
    mutations = load("mutations/results.json")["records"]
    assert len(mutations) == 14
    assert all(
        r["independent_checker"] == "DETECTED" or r["independent_checker"].startswith("REJECTED: ")
        for r in mutations
    )
    assert all(
        r["current_authorization"] == "REJECTED"
        for r in load("security/trust-status.json")["records"]
    )
    archive = OUT / release["archive"]["path"]
    assert digest(archive.read_bytes()) == release["archive"]["sha256"]
    with zipfile.ZipFile(archive) as z:
        manifest = json.loads(z.read("manifest.json"))
        assert set(z.namelist()) == set(manifest["files"]) | {"manifest.json"}
        for name, expected in manifest["files"].items():
            assert digest(z.read(name)) == expected, name
        source = z.read(release["source"]["path"])
        assert digest(source) == release["source"]["sha256"]
        with zipfile.ZipFile(io.BytesIO(source)) as s:
            for name in s.namelist():
                assert s.read(name) == (ROOT / name).read_bytes(), name
        for phase in ("phase23", "phase24"):
            name = f"yaradec-{phase}-replication.zip"
            assert z.read("research/" + name) == (ROOT / "build" / phase / name).read_bytes()
        licenses = json.loads(z.read("license-inventory.json"))
        bom = json.loads(z.read("sbom.cdx.json"))
        assert len(licenses) == len(bom["components"]) == 10
        for item, component in zip(licenses, bom["components"], strict=True):
            assert item["license_files"], item["name"]
            wheel = z.read("wheelhouse/" + item["wheel"])
            assert digest(wheel) == item["sha256"] == component["hashes"][0]["content"]
            if item["name"] in {"yaradec", "yaradec-crypto"}:
                base = ROOT / (
                    "src" if item["name"] == "yaradec" else "packages/yaradec-crypto/src"
                )
                with zipfile.ZipFile(io.BytesIO(wheel)) as w:
                    for name in w.namelist():
                        if ".dist-info/" not in name:
                            assert w.read(name) == (base / name).read_bytes(), name
    specs = [
        (
            "P25-01",
            "Historical bytes and model identities preserved",
            ["baseline/manifest.json", "security-audit.json"],
        ),
        (
            "P25-02",
            "330 Core tests, nine included PostgreSQL tests, clean static checks",
            [
                "regression/full-pytest.log",
                "regression/nine-integration.log",
                "ruff.log",
                "mypy.log",
            ],
        ),
        (
            "P25-03",
            "108 crypto tests; atomic output and passphrase hardening",
            ["crypto-tests.log", "security-audit.json"],
        ),
        (
            "P25-04",
            "Finite RSA and AEAD interoperability with separate OpenSSL entry points",
            ["interop/rsa-interoperability.json", "interop/aead.json"],
        ),
        (
            "P25-05",
            "All three pinned upstream suites and 14 structural mutations pass",
            ["toolchains/results.json", "mutations/results.json"],
        ),
        (
            "P25-06",
            "Current native authority rejected; fresh native deployment blocked",
            ["security/trust-status.json"],
        ),
        (
            "P25-07",
            "Offline model load only; deterministic fallback and no decryption",
            ["model/loading-smoke.json"],
        ),
        (
            "P25-08",
            "Clean offline installed workflow, crypto tests and dependency consistency",
            [
                "first-user.json",
                "clean-crypto-tests.log",
                "dependency-check.log",
                "release-check.json",
            ],
        ),
        (
            "P25-09",
            "Reproducible unpublished macOS arm64 CPython3.13 release",
            ["release-check.json", release["archive"]["path"]],
        ),
    ]
    claims = [
        {
            "id": ident,
            "claim": claim,
            "evidence": [binding("build/phase25/" + name) for name in names],
        }
        for ident, claim, names in specs
    ]
    claims.append(
        {
            "id": "P25-10",
            "claim": "Scoped capabilities and separate readiness decisions",
            "evidence": [
                binding(name)
                for name in (
                    "docs/PHASE25_PRODUCT_READINESS.md",
                    "docs/PAPER_DRAFT.md",
                    "docs/LOCAL_GUIDE.md",
                    "src/yaradec/data/capabilities.json",
                    "build/phase24/claim-evidence-map.json",
                )
            ],
        }
    )
    (OUT / "claim-evidence-map.json").write_text(
        json.dumps(
            {
                "schema": "yaradec.phase25-claims/v1",
                "claims": claims,
                "scope": "Internal reproduction only; no universal correctness claim",
            },
            indent=2,
        )
        + "\n"
    )
    paths = [
        p
        for p in OUT.rglob("*")
        if p.is_file()
        and "release" not in p.relative_to(OUT).parts
        and p.name not in {"manifest.json", "finalize.log", "aead-control"}
        and "__pycache__" not in p.parts
    ]
    paths += [OUT / "baseline/manifest.json"]
    for folder in ("src", "tests", "packages/yaradec-crypto/src", "packages/yaradec-crypto/tests"):
        paths += [
            p
            for p in (ROOT / folder).rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and ".egg-info" not in str(p)
        ]
    paths += list((ROOT / "scripts").glob("phase25*.py"))
    paths += [
        ROOT / name
        for name in (
            "README.md",
            "LICENSE",
            "pyproject.toml",
            "packages/yaradec-crypto/pyproject.toml",
            "packages/yaradec-crypto/README.md",
            "docs/LOCAL_GUIDE.md",
            "docs/DEPLOYMENT.md",
            "docs/PAPER_DRAFT.md",
            "docs/PHASE25_PRODUCT_READINESS.md",
            "native/phase25_aead_interop.c",
        )
    ]
    files = {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in sorted(set(paths))}
    (OUT / "manifest.json").write_text(
        json.dumps(
            {
                "schema": "yaradec.phase25-evidence/v1",
                "revision": "SHA256; no Git metadata",
                "files": files,
            },
            indent=2,
        )
        + "\n"
    )
    for name, expected in files.items():
        assert digest((ROOT / name).read_bytes()) == expected, name
    for claim in claims:
        for item in claim["evidence"]:
            assert digest((ROOT / item["path"]).read_bytes()) == item["sha256"]
    print(
        json.dumps(
            {
                "status": "PASS",
                "evidence_files": len(files),
                "claims": len(claims),
                "archive_files": len(manifest["files"]) + 1,
                "licenses_and_wheels": len(licenses),
                "published": False,
            }
        )
    )


if __name__ == "__main__":
    main()
