"""Exercise the maintained crypto SDK against independent OpenSSL C/CLI entry points."""

import base64
import json
import subprocess
from pathlib import Path

from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from yaradec_crypto import decrypt

OUT = Path("build/phase25/interop")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    prefix = "/opt/homebrew/opt/openssl@3"
    executable = OUT / "aead-control"
    subprocess.run(
        [
            "cc",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I" + prefix + "/include",
            "native/phase25_aead_interop.c",
            "-L" + prefix + "/lib",
            "-lcrypto",
            "-o",
            str(executable),
        ],
        check=True,
    )
    rows = []
    for alg, size in [("A128GCM", 16), ("A256GCM", 32), ("C20P", 32)]:
        cipher = ChaCha20Poly1305(bytes(size)) if alg == "C20P" else AESGCM(bytes(size))
        raw = subprocess.check_output([str(executable), alg, "encrypt"], timeout=10)
        ct = bytes.fromhex(raw.decode())
        obj = {"schema": "yaradec.crypto/v1", "alg": alg}
        for name, data in {
            "ciphertext": ct[:-16],
            "tag": ct[-16:],
            "nonce": bytes(12),
            "aad": b"phase25",
        }.items():
            obj[name] = base64.b64encode(data).decode()
        result = decrypt(json.dumps(obj).encode(), key=bytes(size), authorized=True)
        assert (
            result.authenticated and result.plaintext == b"OpenSSL independent benign AEAD control"
        )
        ct = cipher.encrypt(bytes(12), b"SDK generated benign interop", b"phase25")
        actual = subprocess.check_output([str(executable), alg, "decrypt"], input=ct, timeout=10)
        assert bytes.fromhex(actual.decode()) == b"SDK generated benign interop"
        bad = subprocess.run(
            [str(executable), alg, "decrypt"],
            input=ct[:-1] + bytes([ct[-1] ^ 1]),
            capture_output=True,
            timeout=10,
        )
        assert bad.returncode == 3 and bad.stdout == b""
        rows.append(
            {
                "algorithm": alg,
                "openssl_to_sdk": "PASS",
                "sdk_to_openssl": "PASS",
                "tamper_no_output": "PASS",
            }
        )
    import scripts.phase24_independent as rsa_check

    rsa_check.OUT = OUT
    rsa_check.main()
    openssl = subprocess.check_output([prefix + "/bin/openssl", "version"], text=True).strip()
    (OUT / "aead.json").write_text(
        json.dumps(
            {
                "records": rows,
                "system_openssl": openssl,
                "cryptography_openssl": backend.openssl_version_text(),
                "scope": (
                    "Independent entry points and installed library builds; "
                    "not independent algorithm proofs"
                ),
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps(rows))


if __name__ == "__main__":
    main()
