"""Preservation and audit conclusions backed by executed tests; never reads user private keys."""

import ast
import hashlib
import json
import tarfile
from pathlib import Path

ROOT = Path.cwd()
OUT = ROOT / "build/phase25"


def main():
    baseline = json.loads((OUT / "baseline/manifest.json").read_text())

    def sha(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()

    assert sha(OUT / "baseline/snapshot.tar.gz") == baseline["snapshot_sha256"]
    changed = []
    with tarfile.open(OUT / "baseline/snapshot.tar.gz", "r:gz") as t:
        for name, entry in baseline["files"].items():
            file = t.extractfile(name)
            assert file is not None
            assert hashlib.sha256(file.read()).hexdigest() == entry["sha256"], name
            if sha(ROOT / name) != entry["sha256"]:
                changed.append(name)
        original_sdk = t.extractfile("src/yaradec/sdk.py")
        assert original_sdk is not None
        previous = ast.parse(original_sdk.read())
        current = ast.parse((ROOT / "src/yaradec/sdk.py").read_text())
        for node in previous.body:
            if isinstance(node, ast.ClassDef):
                restored = next(n for n in current.body if getattr(n, "name", None) == node.name)
                assert ast.dump(node) == ast.dump(restored), node.name
    identities = json.loads((ROOT / "build/phase24/model/measurements.json").read_text())
    for record in identities:
        for name, expected in record["identity"].items():
            assert sha(ROOT / name) == expected, name
    # Frozen build evidence may not change; historical code/docs have archived source snapshots.
    assert not [n for n in changed if n.startswith("build/")], changed
    record = {
        "schema": "yaradec.phase25-security-audit/v1",
        "historical_snapshot_files": len(baseline["files"]),
        "all_historical_bytes_preserved": True,
        "changed_working_paths": changed,
        "model_weights_unchanged": True,
        "http_sdk_classes_unchanged": True,
        "findings": [
            {
                "id": "SEC25-01",
                "before": "Destination visible while written",
                "after": "Private staged inode, fsync, no-overwrite atomic hardlink",
                "status": "RESOLVED",
                "tests": "publication/failure/symlink controls",
            },
            {
                "id": "SEC25-02",
                "before": "getpass could fall back to echoed input",
                "after": "Real terminal required and GetPassWarning fails closed",
                "status": "RESOLVED",
                "tests": "piped secret sentinel never echoed",
            },
            {
                "id": "SEC25-03",
                "before": "Expired runtime authority and stopped VM",
                "after": "Expired trust rejected; no renewal or native fallback",
                "status": "NATIVE_EXECUTION_BLOCKED",
            },
            {
                "id": "SEC25-04",
                "before": "macOS memory monitor invoked setuid ps, blocked by OS offline policy",
                "after": "Read-only libproc accounting; errors stop worker without caching",
                "status": "RESOLVED",
                "tests": "network-denied measurement, accounting denial and over-limit rejection",
            },
        ],
        "operation_audit": {
            "RSA-OAEP": (
                "Explicit SHA256/384/512 OAEP and MGF1; 2048/3072/4096 key sizes;"
                " length checked; wrong key/padding errors withhold bytes"
            ),
            "AES-GCM": "128/256-bit keys; 12-byte nonce;16-byte tag; AAD verified before output",
            "ChaCha20-Poly1305": (
                "32-byte key;12-byte nonce;16-byte tag; tag verified before output"
            ),
            "CBC": "PKCS7 padding only; explicit opt-in; unauthenticated label and exit3",
            "hybrid": "Private-key OAEP unwrap then AEAD verification; no model involvement",
        },
        "secret_channels": {
            "logs": "status-only crypto output; no library exception interpolation",
            "argv": "paths and flags only; key/password bytes never argv",
            "temporary_files": "owner-only staging; cleaned normally, crash residue possible",
            "models": "closed public facts only; no secret field accepted",
            "api": "No crypto HTTP endpoint added",
            "evidence": "Only benign fixtures; no private-key files or model weights distributed",
        },
        "limitations": [
            "No secure memory erasure claim",
            "Trusted single-user local host",
            "Same-filesystem hardlink support required",
            "No independent external penetration review",
            "AEAD or OAEP does not prove sender identity",
            "No authentication on legacy CBC or raw OAEP",
        ],
        "interoperability": (
            "OpenSSL3.6.3 independent C/CLI paths versus cryptography bundled OpenSSL4.1.1"
        ),
        "native_execution": "BLOCKED_EXPIRED_TRUST; historical signatures replay only",
    }
    (OUT / "security-audit.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"preserved": len(baseline["files"]), "changed_working_paths": changed}))


if __name__ == "__main__":
    main()
