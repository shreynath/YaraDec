"""Generate local-only TLS material for exercising the private-beta gateway."""

from __future__ import annotations

import subprocess
from pathlib import Path


def main() -> None:
    root = Path("build/phase11")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root.chmod(0o700)
    key = root / "tls.key"
    cert = root / "tls.crt"
    if not key.exists() or not cert.exists():
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "7",
                "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
    # Compose secrets are bind-mounted and read by uid 10001. The private parent
    # directory remains 0700; the file must be readable inside the container.
    key.chmod(0o444)
    cert.chmod(0o444)
    print("local TLS test material is ready; it is not a production certificate")


if __name__ == "__main__":
    main()
