"""Revalidate the actual local host, then issue a v2 record; does not onboard trust."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from yaradec.verification.trust import host_binding


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", type=Path, required=True)
    parser.add_argument("--private-key", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--api-url", default="http://127.0.0.1:8745/health/ready")
    parser.add_argument("--image", default="yaradec-native-sandbox:4.5.8-phase12")
    parser.add_argument("--trust", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    binding = host_binding()
    suite_sha = hashlib.sha256(args.suite.read_bytes()).hexdigest()
    subprocess.run(
        [
            sys.executable,
            str(args.suite),
            "--runtime",
            "runsc",
            "--image",
            args.image,
            "--output",
            str(args.output / "probes"),
            "--api-health",
            args.api_url,
        ],
        check=True,
    )
    if (
        host_binding() != binding
        or hashlib.sha256(args.suite.read_bytes()).hexdigest() != suite_sha
    ):
        raise RuntimeError("host or suite changed during validation")
    record = json.loads((args.output / "probes/sandbox-attestation.json").read_text())
    if record.get("accepted") is not True:
        raise RuntimeError("isolation suite did not pass")
    expiry = datetime.now(UTC) + timedelta(days=7)
    if args.trust:
        key_id = hashlib.sha256(args.public_key.read_bytes()).hexdigest()
        key = json.loads(args.trust.read_text())["keys"][key_id]
        if key["revoked"] is not False or binding["host_id"] not in key["host_ids"]:
            raise RuntimeError("current host signing authorization missing")
        expiry = min(expiry, datetime.fromisoformat(key["expires_at"]))
        if expiry <= datetime.now(UTC):
            raise RuntimeError("signing authorization expired")
    record.update(
        schema="yaradec.sandbox-attestation/v2",
        execution_binding=binding,
        expires_at=expiry.isoformat(),
        signing_key_sha256=hashlib.sha256(args.public_key.read_bytes()).hexdigest(),
        isolation_test_suite_sha256=suite_sha,
        evidence_sha256=hashlib.sha256(
            (args.output / "probes/isolation-report.json").read_bytes()
        ).hexdigest(),
    )
    target = args.output / "attestation.json"
    target.write_text(json.dumps(record, indent=2) + "\n")
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(args.private_key),
            "-rawin",
            "-in",
            str(target),
            "-out",
            str(args.output / "attestation.sig"),
        ],
        check=True,
    )
    target.chmod(0o444)
    print(json.dumps({"attestation": str(target), "trust_onboarded": False}))


if __name__ == "__main__":
    main()
