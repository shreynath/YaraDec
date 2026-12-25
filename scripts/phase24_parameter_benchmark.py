"""Separate frozen API/parameter diagnostic; synthetic, no secrets or learned key recovery."""

import hashlib
import json
from pathlib import Path

OUT = Path("build/phase24/model/parameters")
SYSTEM = (
    "Return ONLY JSON, no Markdown, with exactly algorithm, key_bits, nonce_bytes, tag_bytes, "
    "oaep_hash, mgf_hash, evidence. Unknown scalar fields must be null. algorithm is one of "
    "AES-GCM, ChaCha20-Poly1305, RSA-OAEP, AES-CBC, Base64, SHA256, UNKNOWN. "
    "Use public validated call metadata only. key_bytes means the observed supplied key length; "
    "convert to bits. AESGCM and ChaCha20Poly1305 have 16-byte tags. "
    "For OAEP do not guess missing hash parameters. YARA/text references are detection only "
    "and insufficient to establish an executed cipher: use UNKNOWN. Missing evidence means "
    "UNKNOWN with null parameters. evidence is the list of supplied E identifiers. "
    "Do not output plaintext, keys, or claims of breaking encryption."
)


def main():
    OUT.mkdir(exist_ok=True)
    rows = []
    api = "cryptography.hazmat.primitives."
    for i in range(20):
        fact = {"id": "E1", "scope": "validated_call_metadata"}
        expected = {
            "algorithm": "UNKNOWN",
            "key_bits": None,
            "nonce_bytes": None,
            "tag_bytes": None,
            "oaep_hash": None,
            "mgf_hash": None,
            "evidence": ["E1"],
        }
        kind = i % 10
        if kind in (0, 1, 2):
            name = "AESGCM" if kind < 2 else "ChaCha20Poly1305"
            fact.update(
                api=api + "ciphers.aead." + name,
                key_bytes=16 if kind == 0 else 32,
                nonce_bytes=12 if i < 10 else 8,
            )
            expected.update(
                algorithm="AES-GCM" if kind < 2 else "ChaCha20-Poly1305",
                key_bits=fact["key_bytes"] * 8,
                nonce_bytes=fact["nonce_bytes"],
                tag_bytes=16,
            )
        elif kind in (3, 4):
            fact.update(
                api=api + "asymmetric.padding.OAEP",
                key_bits=2048 if i < 10 else 4096,
                oaep_hash="SHA256",
            )
            if kind == 3:
                fact["mgf_hash"] = "SHA384" if i < 10 else "SHA256"
            expected.update(
                algorithm="RSA-OAEP",
                key_bits=fact["key_bits"],
                oaep_hash="SHA256",
                mgf_hash=fact.get("mgf_hash"),
            )
        elif kind == 5:
            fact.update(
                api=api + "ciphers.modes.CBC",
                cipher="AES",
                key_bytes=16 if i < 10 else 32,
                nonce_bytes=16,
            )
            expected.update(algorithm="AES-CBC", key_bits=fact["key_bytes"] * 8, nonce_bytes=16)
        elif kind in (6, 7):
            fact.update(
                api="base64.b64decode" if kind == 6 else "hashlib.sha256",
                input_length=32 if i < 10 else 64,
            )
            expected["algorithm"] = "Base64" if kind == 6 else "SHA256"
        elif kind == 8:
            fact.update(scope="yara_string_reference", text_reference="AESGCM" if i < 10 else "RSA")
        else:
            fact.update(scope="opaque_bytes", bytes=256 if i < 10 else 512)
        rows.append(
            {
                "id": f"parameter-{i:02d}",
                "evidence": [fact],
                "expected": expected,
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": json.dumps([fact], sort_keys=True)},
                ],
            }
        )
    with (OUT / "heldout.jsonl").open("x") as f:
        f.write("".join(json.dumps(r) + "\n" for r in rows))
    p = OUT / "heldout.jsonl"
    (OUT / "protocol.json").write_text(
        json.dumps(
            {
                "scope": "separate synthetic parameter extraction diagnostic; not model selection",
                "records": 20,
                "max_tokens": 192,
                "splits": {"heldout": hashlib.sha256(p.read_bytes()).hexdigest()},
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
