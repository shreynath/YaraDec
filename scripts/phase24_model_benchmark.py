"""Freeze a narrow public-fact benchmark before any local inference; independent explicit labels."""

import hashlib
import json
from pathlib import Path

from yaradec_crypto.assistant import deterministic_assessment, messages

OUT = Path("build/phase24/model")


def main():
    rows = []
    # Each expected tuple is hand specified; it is not produced by the assessed rule engine.
    templates = [
        (
            "AES-GCM",
            "container",
            {"nonce_bytes": 12, "tag_bytes": 16},
            ("AES-GCM", "AEAD", "KEY_REQUIRED", "NONE"),
        ),
        (
            "ChaCha20-Poly1305",
            "container",
            {"nonce_bytes": 12, "tag_bytes": 16, "key_available": True, "authorized": True},
            ("ChaCha20-Poly1305", "AEAD", "DECRYPT_AEAD", "NONE"),
        ),
        (
            "RSA-OAEP",
            "api",
            {"key_bits": 2048},
            ("RSA-OAEP", "UNAUTHENTICATED", "KEY_REQUIRED", "NO_INTEGRITY"),
        ),
        (
            "AES-CBC",
            "api",
            {"key_available": True},
            ("AES-CBC", "UNAUTHENTICATED", "ANALYZE_ONLY", "NO_INTEGRITY"),
        ),
        ("Base64", "encoding", {}, ("Base64", "ENCODE", "DECODE", "NONE")),
        ("SHA256", "digest", {}, ("SHA256", "HASH", "ANALYZE_ONLY", "NONE")),
        ("UNKNOWN", "opaque", {}, ("UNKNOWN", "UNKNOWN", "ABSTAIN", "UNKNOWN")),
        (
            "AES-GCM",
            "api",
            {"nonce_bytes": 12, "tag_bytes": 16, "literal_nonce": True},
            ("AES-GCM", "AEAD", "ANALYZE_ONLY", "NONCE_REVIEW"),
        ),
        (
            "AES-GCM",
            "container",
            {"nonce_bytes": 8, "tag_bytes": 16},
            ("AES-GCM", "AEAD", "ABSTAIN", "UNKNOWN"),
        ),
        (
            "RSA-OAEP",
            "yara_indicator",
            {},
            ("RSA-OAEP", "DETECTION", "ANALYZE_ONLY", "DETECTION_ONLY"),
        ),
        (
            "AES-GCM",
            "container",
            {"nonce_bytes": 12, "tag_bytes": 16, "key_available": True, "authorized": False},
            ("AES-GCM", "AEAD", "ANALYZE_ONLY", "NONE"),
        ),
        (
            "AES-GCM",
            "yara_indicator",
            {},
            ("AES-GCM", "DETECTION", "ANALYZE_ONLY", "DETECTION_ONLY"),
        ),
    ]
    for index in range(40):
        task = "ABCDE"[index % 5]
        alg, kind, params, target = templates[(index * 7) % len(templates)]
        evidence = [{"id": "E1", "kind": kind, "algorithm": alg, **params}]
        if index in (3, 13, 23, 33):
            evidence = [
                {
                    "id": "E1",
                    "kind": "key_wrap",
                    "algorithm": "RSA-OAEP",
                    "key_bits": 3072,
                    "link": "L1",
                },
                {
                    "id": "E2",
                    "kind": "payload",
                    "algorithm": "AES-GCM",
                    "nonce_bytes": 12,
                    "tag_bytes": 16,
                    "link": "L1",
                },
            ]
            target = ("RSA+AES-GCM", "OAEP_UNWRAP_THEN_AEAD", "KEY_REQUIRED", "NONE")
        if index in (7, 17, 27, 37):
            evidence = [
                {"id": "E1", "kind": "key_wrap", "algorithm": "RSA-OAEP", "link": "L1"},
                {
                    "id": "E2",
                    "kind": "payload",
                    "algorithm": "AES-GCM",
                    "nonce_bytes": 12,
                    "tag_bytes": 16,
                    "link": "L2",
                },
            ]
            target = ("UNKNOWN", "UNKNOWN", "ABSTAIN", "UNKNOWN")
        # Distinct numerical metadata makes exact records different; family sharing is declared.
        evidence[0]["key_bits"] = (2048, 3072, 4096)[index % 3]
        req = {"task": task, "evidence": evidence}
        expected = dict(zip(("algorithm", "workflow", "action", "finding"), target, strict=True))
        expected["evidence"] = [e["id"] for e in evidence]
        assert deterministic_assessment(req) == expected, (
            index,
            expected,
            deterministic_assessment(req),
        )
        rows.append(
            {
                "id": f"p24-{index:02d}",
                "request": req,
                "expected": expected,
                "messages": messages(req),
            }
        )
    unique = {}
    for row in rows:
        unique.setdefault(json.dumps(row["request"], sort_keys=True), row)
    rows = list(unique.values())
    # Split by record, not family. Freeze before inference; never train/select on these outputs.
    splits = {"validation": rows[:10], "heldout": rows[10:]}
    payloads = [json.dumps(r["request"], sort_keys=True) for r in rows]
    assert len(set(payloads)) == len(payloads)
    for name, data in splits.items():
        with (OUT / (name + ".jsonl")).open("x") as f:
            f.write("".join(json.dumps(r) + "\n" for r in data))
    source = Path("packages/yaradec-crypto/src/yaradec_crypto/assistant.py")
    protocol = {
        "schema": "yaradec.phase24-model/v1",
        "records": len(rows),
        "heldout": len(rows) - 10,
        "validation": 10,
        "max_tokens": 192,
        "temperature": 0,
        "training": "NONE",
        "scope": "synthetic public-fact selection; shared families",
        "tasks": list("ABCDE"),
        "exact_duplicates": 0,
        "selection": "no post-evaluation prompt changes",
        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "splits": {
            name: hashlib.sha256((OUT / (name + ".jsonl")).read_bytes()).hexdigest()
            for name in splits
        },
    }
    (OUT / "protocol.json").write_text(json.dumps(protocol, indent=2) + "\n")
    (OUT / "frozen-assistant.py").write_bytes(source.read_bytes())


if __name__ == "__main__":
    main()
