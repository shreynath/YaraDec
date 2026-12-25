"""Create local deployment credentials once. Never print secrets or overwrite existing ones."""

import hashlib
import json
import secrets
from pathlib import Path


def main() -> None:
    root = Path("build/phase10")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root.chmod(0o700)
    env = root / "deployment.env"
    if not env.exists():
        token = secrets.token_urlsafe(32)
        values = {
            "POSTGRES_PASSWORD": secrets.token_hex(24),
            "S3_ACCESS_KEY": "yaradec-local",
            "S3_SECRET_KEY": secrets.token_hex(24),
            "TOKEN_HASHES": json.dumps(
                {"local": hashlib.sha256(token.encode()).hexdigest()}, separators=(",", ":")
            ),
            "API_PORT": "8745",
        }
        env.write_text("\n".join(f"{k}={v}" for k, v in values.items()) + "\n")
        env.chmod(0o600)
        (root / "api-token").write_text(token)
        (root / "api-token").chmod(0o600)
    values = dict(line.split("=", 1) for line in env.read_text().splitlines())
    config = root / "s3-credentials.json"
    if not config.exists():
        config.write_text(
            json.dumps(
                {
                    "identities": [
                        {
                            "name": "yaradec",
                            "credentials": [
                                {
                                    "accessKey": values["S3_ACCESS_KEY"],
                                    "secretKey": values["S3_SECRET_KEY"],
                                }
                            ],
                            "actions": ["Admin", "Read", "Write", "List", "Tagging"],
                        }
                    ]
                }
            )
        )
        # The parent is 0700 on the host; the secret bind mount is readable by the
        # non-root storage container, without exposing the containing directory.
        config.chmod(0o444)
    print("Local configuration ready in build/phase10; credentials were not printed.")


if __name__ == "__main__":
    main()
