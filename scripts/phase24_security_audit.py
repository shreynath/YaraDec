"""Evidence inventory and secret-boundary audit; does not open any production private key."""

import ast
import hashlib
import importlib.metadata
import json
from pathlib import Path

ROOT = Path.cwd()
OUT = ROOT / "build/phase24"


def main():
    baseline = json.loads((OUT / "baseline/manifest.json").read_text())
    for name, expected in baseline["implementation"].items():
        if name.startswith("src/"):
            assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == expected, name
    for name, expected in baseline["weights"].items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == expected, name
    for name, expected in baseline["phase23_files"].items():
        p = ROOT / name
        if name == "docs/PAPER_DRAFT.md":
            p = OUT / "baseline/paper-before-phase24.md"
        assert hashlib.sha256(p.read_bytes()).hexdigest() == expected["sha256"], name
    for p in (ROOT / "packages/yaradec-crypto/src").rglob("*.py"):
        tree = ast.parse(p.read_text())
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = (
                    [a.name for a in node.names]
                    if isinstance(node, ast.Import)
                    else [node.module or ""]
                )
                assert not any(
                    n.split(".")[0] in {"requests", "httpx", "socket", "urllib"} for n in names
                ), p
    prompts = []
    for folder in (OUT / "model", OUT / "model/parameters"):
        for p in folder.glob("*.jsonl"):
            for line in p.read_text().splitlines():
                row = json.loads(line)
                for message in row.get("messages", []):
                    text = message["content"]
                    assert "-----BEGIN" not in text and "PRIVATE-PLAINTEXT" not in text
                    prompts.append(hashlib.sha256(text.encode()).hexdigest())
    for p in OUT.rglob("*.log"):
        assert b"-----BEGIN PRIVATE KEY-----" not in p.read_bytes(), p
    deps = {}
    for name in ("cryptography", "cffi", "pytest"):
        m = importlib.metadata.metadata(name)
        deps[name] = {
            "version": m["Version"],
            "license": m.get("License-Expression") or m.get("License"),
        }
    record = {
        "scope": "Static boundary checks plus executed negative tests; not a formal security proof",
        "yara_source_unchanged": True,
        "historical_evidence_verified": len(baseline["phase23_files"]),
        "model_weights_unchanged": True,
        "prompt_messages_checked": len(prompts),
        "raw_private_keys_in_prompts": False,
        "private_key_log_markers_found": False,
        "package_network_imports": False,
        "dependencies": deps,
        "decryption_authorization": (
            "explicit per-call flag; human permission cannot be inferred by cryptography"
        ),
        "secret_retention": (
            "SDK bytes may have interpreter/OpenSSL copies; no secure-zeroization claim"
        ),
        "test_key": "Only disposable generated demo test key; excluded from evidence archives",
        "threat_model": (
            "Trusted single-user local host; no service, admin or compromised-process protection"
        ),
        "limitations": [
            "No external penetration audit",
            "No certificate chain validation",
            "No keyless decryption",
            "No runtime hardware side-channel certification",
            "Model decisions never execute decryption",
        ],
    }
    (OUT / "security/key-handling-audit.json").write_text(json.dumps(record, indent=2) + "\n")
    print(
        json.dumps(
            {
                k: v
                for k, v in record.items()
                if k
                in (
                    "yara_source_unchanged",
                    "historical_evidence_verified",
                    "prompt_messages_checked",
                )
            }
        )
    )


if __name__ == "__main__":
    main()
