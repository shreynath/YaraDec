"""Record host capabilities without promoting runc controls to runsc evidence."""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
from pathlib import Path

from yaradec.verification.sandbox import status


def main() -> None:
    runtimes = json.loads(
        subprocess.run(
            ["docker", "info", "--format", "{{json .Runtimes}}"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    image_id = subprocess.run(
        [
            "docker", "image", "inspect", "yaradec-native-sandbox:4.5.8-phase11",
            "--format", "{{.Id}}",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    protocol = Path("build/phase11/trusted-runc-protocol.json")
    report = {
        "schema": "yaradec.sandbox-host-audit/v1",
        "host": platform.platform(),
        "docker_runtimes": sorted(runtimes),
        "runsc_status": status().to_dict(),
        "firecracker_binary": shutil.which("firecracker"),
        "qemu_binary": shutil.which("qemu-system-aarch64"),
        "scanner_image_id": image_id,
        "trusted_protocol_sha256": hashlib.sha256(protocol.read_bytes()).hexdigest(),
        "trusted_protocol_only": True,
        "required_untrusted_properties": {
            "runsc_runtime": "NOT_DEMONSTRATED",
            "network_denial_inside_runsc": "NOT_DEMONSTRATED",
            "filesystem_denial_inside_runsc": "NOT_DEMONSTRATED",
            "resource_exhaustion_inside_runsc": "NOT_DEMONSTRATED",
            "cancellation_cleanup_inside_runsc": "NOT_DEMONSTRATED",
            "host_escape_review": "NOT_DEMONSTRATED",
        },
        "production_native_verification_enabled": False,
    }
    Path("build/phase11/sandbox-host-audit.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
