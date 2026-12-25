"""Redistributable, freshly generated benign fixtures; no real secret is included."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .cli import write_private


def create_demo(directory: Path) -> dict[str, Any]:
    directory.mkdir(mode=0o700)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    write_private(directory / "TEST-ONLY-private.pem", private)
    plain = b"YaraDec disposable authorized hybrid demonstration.\n"
    cek, nonce = os.urandom(32), os.urandom(12)
    aad = b"public demo metadata"
    ct = AESGCM(cek).encrypt(nonce, plain, aad)
    wrapped = key.public_key().encrypt(
        cek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"")
    )
    obj = {
        "schema": "yaradec.crypto/v1",
        "alg": "RSA-OAEP+A256GCM",
        "oaep_hash": "SHA256",
        "mgf_hash": "SHA256",
    }
    for name, value in {
        "ciphertext": ct[:-16],
        "tag": ct[-16:],
        "nonce": nonce,
        "aad": aad,
        "wrapped_key": wrapped,
        "label": b"",
    }.items():
        obj[name] = base64.b64encode(value).decode()
    write_private(directory / "hybrid.json", json.dumps(obj, indent=2).encode())
    obj["tag"] = base64.b64encode(bytes([ct[-16] ^ 1]) + ct[-15:]).decode()
    write_private(directory / "tampered.json", json.dumps(obj, indent=2).encode())
    write_private(directory / "expected-BENIGN.txt", plain)
    write_private(directory / "README.txt", b"TEST-ONLY key. Never protect real data with it.\n")
    return {
        "status": "DEMO_CREATED",
        "test_only": True,
        "files": [
            "TEST-ONLY-private.pem",
            "hybrid.json",
            "tampered.json",
            "expected-BENIGN.txt",
            "README.txt",
        ],
    }
