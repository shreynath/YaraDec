"""Independent CLI interoperability and adversarial boundaries, with ephemeral test secrets."""

import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from yaradec_crypto import decrypt
from yaradec_crypto.cli import write_private

OUT = Path("build/phase24")
OPENSSL = "/opt/homebrew/opt/openssl@3/bin/openssl"


def main():
    records = []
    with tempfile.TemporaryDirectory(prefix="yaradec-phase24-interop-") as raw:
        work = Path(raw)
        for bits in (2048, 3072, 4096):
            key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
            private = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            write_private(work / "test-private.pem", private)
            (work / "test-public.pem").write_bytes(
                key.public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                )
            )
            plain = b"Independent CLI benign test only."
            (work / "input").write_bytes(plain)
            common = [
                OPENSSL,
                "pkeyutl",
                "-pkeyopt",
                "rsa_padding_mode:oaep",
                "-pkeyopt",
                "rsa_oaep_md:sha256",
                "-pkeyopt",
                "rsa_mgf1_md:sha384",
            ]
            subprocess.run(
                common
                + [
                    "-encrypt",
                    "-pubin",
                    "-inkey",
                    str(work / "test-public.pem"),
                    "-in",
                    str(work / "input"),
                    "-out",
                    str(work / "cipher"),
                ],
                check=True,
                capture_output=True,
                timeout=15,
            )
            cipher = (work / "cipher").read_bytes()
            data = json.dumps(
                {
                    "schema": "yaradec.crypto/v1",
                    "alg": "RSA-OAEP",
                    "oaep_hash": "SHA256",
                    "mgf_hash": "SHA384",
                    "label": "",
                    "ciphertext": base64.b64encode(cipher).decode(),
                }
            ).encode()
            result = decrypt(data, key=private, authorized=True, allow_unauthenticated=True)
            assert result.plaintext == plain and not result.authenticated
            ciphertext = key.public_key().encrypt(
                plain,
                padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA384()), algorithm=hashes.SHA256(), label=b""
                ),
            )
            (work / "cipher").write_bytes(ciphertext)
            value = subprocess.run(
                common
                + [
                    "-decrypt",
                    "-inkey",
                    str(work / "test-private.pem"),
                    "-in",
                    str(work / "cipher"),
                ],
                check=True,
                capture_output=True,
                timeout=15,
            )
            assert value.stdout == plain
            records.append(
                {
                    "bits": bits,
                    "openssl_to_sdk": "PASS",
                    "sdk_to_openssl": "PASS",
                    "hash": "SHA256",
                    "mgf": "SHA384",
                    "integrity": "UNAUTHENTICATED",
                }
            )
            (work / "test-private.pem").unlink()
    version = subprocess.run(
        [OPENSSL, "version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    (OUT / "rsa-interoperability.json").write_text(
        json.dumps(
            {
                "openssl": version,
                "binary_sha256": hashlib.sha256(Path(OPENSSL).read_bytes()).hexdigest(),
                "records": records,
                "private_keys_retained": False,
                "scope": "Different API path, not independent cryptographic implementations",
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps({"interoperability_cases": len(records) * 2, "status": "PASS"}))


if __name__ == "__main__":
    main()
