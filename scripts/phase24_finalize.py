"""Bind Phase24 claims to immutable evidence; retain historical manuscript snapshots."""

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase24"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def artifact(name):
    path = ROOT / name
    return {"path": name, "sha256": digest(path), "bytes": path.stat().st_size}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepackage", action="store_true")
    args = parser.parse_args()
    baseline = json.loads((OUT / "baseline/manifest.json").read_text())
    for name, entry in baseline["phase23_files"].items():
        path = (
            OUT / "baseline/paper-before-phase24.md"
            if name == "docs/PAPER_DRAFT.md"
            else ROOT / name
        )
        assert digest(path) == entry["sha256"], name
    for name, expected in baseline["weights"].items():
        assert digest(ROOT / name) == expected, name
    for folder in (OUT / "model", OUT / "model/parameters"):
        protocol = json.loads((folder / "protocol.json").read_text())
        for split, expected in protocol["splits"].items():
            assert digest(folder / (split + ".jsonl")) == expected
        completion = json.loads((folder / "inference-completion.json").read_text())
        assert digest(folder / "protocol.json") == completion["protocol_sha256"]
        for name, expected in completion["outputs"].items():
            assert digest(ROOT / name) == expected
    assert (
        digest(OUT / "model/frozen-assistant.py")
        == json.loads((OUT / "model/protocol.json").read_text())["source_sha256"]
    )
    for run in json.loads((OUT / "model/measurements.json").read_text()):
        for name, expected in run["identity"].items():
            assert digest(ROOT / name) == expected, name
    definitions = [
        (
            "P24-C01",
            (
                "The optional crypto distribution leaves original YaraDec source "
                "and frozen research evidence unchanged."
            ),
            [
                "baseline/manifest.json",
                "security/key-handling-audit.json",
                "regression/full-pytest.log",
            ],
            "SHA256 baseline audit and 321 existing PostgreSQL-backed tests",
            "Existing Phase23 limitations unchanged",
        ),
        (
            "P24-C02",
            (
                "Explicit supplied-key AEAD and RSA-OAEP controls pass; raw RSA a"
                "nd CBC never claim authenticated plaintext."
            ),
            ["crypto-tests.log", "rsa-interoperability.json", "demo-cli.json"],
            "87 tests, published known-answer vectors, six OpenSSL CLI interoperability cases",
            "Finite tested parameters; not certification, keyless decryption, or sender identity",
        ),
        (
            "P24-C03",
            "Format recognition and static API analysis are bounded and deliberately partial.",
            ["format-support.json", "yara-integration.json", "crypto-tests.log"],
            (
                "Maintained serialization libraries, closed envelope schemas and "
                "controlled negative tests"
            ),
            "OpenPGP framing only; no general native-code analysis or certificate trust validation",
        ),
        (
            "P24-C04",
            "Neither tested model satisfies the strict workflow or parameter output contract.",
            [
                "model/protocol.json",
                "model/evaluation.json",
                "model/diagnostic-evaluation.json",
                "model/parameters/protocol.json",
            ],
            (
                "Frozen synthetic cases, saved offline outputs, exact labels and "
                "separate diagnostic scoring"
            ),
            "Shared families; public-fact selection; fence removal never counted as raw compliance",
        ),
        (
            "P24-C05",
            (
                "The larger local model fits the bounded run but has no verified "
                "incremental workflow benefit."
            ),
            [
                "model/measurements.json",
                "model/parameters/measurements.json",
                "model/sdk-smoke.json",
            ],
            (
                "Measured local MLX allocation, first-load timing, per-record lat"
                "ency and deterministic gate"
            ),
            (
                "OS caches not purged; no model adoption or training; no arbitrar"
                "y-program generalization"
            ),
        ),
        (
            "P24-C06",
            (
                "Private keys stay outside model prompts and logs; authorization "
                "and output-release boundaries are tested."
            ),
            [
                "security/key-handling-audit.json",
                "security/offline-mode-check.json",
                "crypto-tests.log",
            ],
            (
                "Static import/prompt audit, OS network-denied diagnostic, negati"
                "ve tests and private-file checks"
            ),
            (
                "No secure memory zeroization; trusted single-user host; explicit"
                " authorization is a user declaration"
            ),
        ),
        (
            "P24-C07",
            (
                "The four unchanged runtime attestations remain accepted on the r"
                "ecorded host before expiry."
            ),
            ["security/current-trust.json", "security/trust-check.log"],
            "Boot, image, runtime, signature, expiry and negative identity checks",
            (
                "Expiry 2026-12-04T22:02:11.906317Z; historical probes, no univer"
                "sal host authorization"
            ),
        ),
    ]
    claims = []
    for ident, claim, paths, method, limits in definitions:
        claims.append(
            {
                "id": ident,
                "claim": claim,
                "status": "SUPPORTED_WITH_STATED_SCOPE",
                "artifacts": [artifact("build/phase24/" + p) for p in paths],
                "verification_method": method,
                "remaining_uncertainty": limits,
            }
        )
    if not args.prepackage:
        package = json.loads((OUT / "package-check.json").read_text())
        assert package["status"] == "PASS"
        claims.append(
            {
                "id": "P24-C08",
                "claim": (
                    "The unpublished archive installs and runs offline on a clean sam"
                    "e-host environment."
                ),
                "status": "SUPPORTED_WITH_STATED_SCOPE",
                "artifacts": [
                    artifact("build/phase24/package-check.json"),
                    artifact("build/phase24/" + package["archive"]["path"]),
                ],
                "verification_method": (
                    "Two identical archive/wheel builds; independent base install; op"
                    "tional tests and RSA2048 CLI"
                ),
                "remaining_uncertainty": (
                    "macOS arm64 Python3.13 wheelhouse; not unaffiliated replication"
                ),
            }
        )
    mapping = {
        "schema": "yaradec.phase24-claims/v1",
        "claims": claims,
        "report": artifact("docs/PHASE24_CRYPTOGRAPHIC_ANALYSIS.md"),
        "manuscript": artifact("docs/PAPER_DRAFT.md"),
        "historical_map": artifact("build/phase23/claim-evidence-map.json"),
        "hash_cycle_policy": (
            "Internal prepackage map excludes P24-C08; external final map adds archive digest"
        ),
    }
    name = "claim-evidence-map-prepackage.json" if args.prepackage else "claim-evidence-map.json"
    (OUT / name).write_text(json.dumps(mapping, indent=2) + "\n")
    if args.prepackage:
        return
    summary = {
        "schema": "yaradec.phase24-completion/v1",
        "date": "2026-12-04",
        "yara_tests": 321,
        "crypto_tests": 87,
        "skipped_tests": 0,
        "original_yara_source_unchanged": True,
        "rsa_2048": "SUPPLIED_KEY_OAEP_AND_AUTHENTICATED_HYBRID_TESTED",
        "keyless_decryption": "UNAVAILABLE",
        "crypto_readiness": "EXPERIMENTAL_EXPLICIT_SUBSET",
        "model_readiness": "NOT_ADOPTED; no verified incremental contribution",
        "new_training": "NOT_JUSTIFIED",
        "publication": "UNPUBLISHED",
        "private_service": "NOT_DEPLOYED",
        "package": package,
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    files = {}
    for path in sorted(OUT.rglob("*")):
        if not path.is_file() or any(
            p in path.parts
            for p in ("replication-kit", "Qwen2.5-Coder-7B-Instruct-4bit", "__pycache__")
        ):
            continue
        if "private" in path.name.lower() or path.name in (
            "evidence-manifest.json",
            "evidence-manifest.sha256",
            "finalize.log",
        ):
            continue
        files[str(path.relative_to(ROOT))] = {"sha256": digest(path), "bytes": path.stat().st_size}
    for directory in ("packages/yaradec-crypto/src", "packages/yaradec-crypto/tests"):
        for p in (ROOT / directory).rglob("*"):
            if p.is_file() and "__pycache__" not in p.parts:
                files[str(p.relative_to(ROOT))] = {"sha256": digest(p), "bytes": p.stat().st_size}
    paths = list((ROOT / "scripts").glob("phase24*.py")) + [
        ROOT / p
        for p in (
            "docs/PHASE24_CRYPTOGRAPHIC_ANALYSIS.md",
            "docs/PAPER_DRAFT.md",
            "packages/yaradec-crypto/README.md",
            "packages/yaradec-crypto/pyproject.toml",
            "packages/yaradec-crypto/LICENSE",
        )
    ]
    for p in paths:
        files[str(p.relative_to(ROOT))] = {"sha256": digest(p), "bytes": p.stat().st_size}
    (OUT / "evidence-manifest.json").write_text(
        json.dumps(
            {
                "schema": "yaradec.phase24-evidence/v1",
                "files": files,
                "excluded": (
                    "Model weights are referenced by verified identity; all private-k"
                    "ey files excluded"
                ),
            },
            indent=2,
        )
        + "\n"
    )
    (OUT / "evidence-manifest.sha256").write_text(
        digest(OUT / "evidence-manifest.json") + "  evidence-manifest.json\n"
    )
    print(
        json.dumps(
            {"claims": len(claims), "evidence_files": len(files), "archive": package["archive"]}
        )
    )


if __name__ == "__main__":
    main()
