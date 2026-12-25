"""Create disposable demonstration files and a TEST-ONLY key in a new private directory."""

import argparse
import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from yaradec_crypto import decrypt
from yaradec_crypto.cli import write_private


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output
    out.mkdir(mode=0o700)
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    write_private(out / "TEST-ONLY-private.pem", key)
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (out / "public.pem").write_bytes(public)
    plain = b"YaraDec Phase24 benign authorized RSA-2048 hybrid demonstration.\n"
    cek = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"benign demonstration"
    ct = AESGCM(cek).encrypt(nonce, plain, aad)
    wrapped = private.public_key().encrypt(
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
        "label": b"",
        "wrapped_key": wrapped,
    }.items():
        obj[name] = base64.b64encode(value).decode()
    data = json.dumps(obj, indent=2).encode()
    (out / "hybrid.json").write_bytes(data)
    (out / "expected-BENIGN.txt").write_bytes(plain)
    (out / "README.txt").write_text(
        "DISPOSABLE TEST KEY: NEVER use for real secrets. Generated locally.\n"
    )
    result = decrypt(data, key=key, authorized=True)
    assert result.authenticated and result.plaintext == plain
    print(json.dumps({"status": result.status, "rsa_bits": 2048, "test_only": True}))


if __name__ == "__main__":
    main()
