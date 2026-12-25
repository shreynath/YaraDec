"""Compile diagnostic fixtures with pinned upstream releases; do not register new backends."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import urllib.request
from pathlib import Path

from yaradec.production.discovery import detect_artifacts
from yaradec.production.recovery import recover_artifact

RELEASES = {
    "4.4.0": "1a85738e9af3c77acf035d0be4fe432e476bf82e",
    "4.5.4": "7ff39042be5c63682a037e13a75221d59393cf8b",
}


def main() -> None:
    root = Path("build/phase10/compatibility").resolve()
    root.mkdir(parents=True, exist_ok=True)
    source = 'rule compat { strings: $a = "needle" condition: filesize > 2 and $a }\n'
    (root / "fixture.yar").write_text(source)
    reports = []
    for version, commit in RELEASES.items():
        archive = root / f"yara-{version}.tar.gz"
        if not archive.exists():
            with urllib.request.urlopen(
                f"https://api.github.com/repos/VirusTotal/yara/tarball/{commit}", timeout=30
            ) as r:
                archive.write_bytes(r.read(30 * 1024**2))
        # Archive is pinned upstream source, not a submitted input. The build
        # container receives only this study directory; it has no network access.
        command = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--cpus",
            "2",
            "--memory",
            "2g",
            "--volume",
            f"{root}:/study",
            "yaradec-yara:4.5.8",
            "sh",
            "-c",
            (
                "mkdir /tmp/yara-study && "
                f"tar -xzf /study/yara-{version}.tar.gz -C /tmp/yara-study "
                "--strip-components=1 && cd /tmp/yara-study && ./bootstrap.sh && "
                "./configure --disable-shared && make -j2 && "
                f"./yarac /study/fixture.yar /study/fixture-{version}.yarc && "
                "./yarac --version && "
                f"cp libyara/include/yara/exec.h /study/exec-{version}.h && "
                f"cp libyara/include/yara/arena.h /study/arena-{version}.h"
            ),
        ]
        with (root / f"build-{version}.log").open("w") as log:
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=300)
        data = (root / f"fixture-{version}.yarc").read_bytes()
        discovery = detect_artifacts(io.BytesIO(data))
        recovery = recover_artifact(data)
        reports.append(
            {
                "version": version,
                "commit": commit,
                "source_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "fixture_sha256": hashlib.sha256(data).hexdigest(),
                "arena_version": data[4],
                "section_count": data[5],
                "discovery_status": discovery.status,
                "recovery_status": recovery.status,
                "source_equal": recovery.sources.get("default") == source,
                "header_hashes": {
                    name: hashlib.sha256((root / f"{name}-{version}.h").read_bytes()).hexdigest()
                    for name in ("exec", "arena")
                },
                "complete_backend_support_claimed": False,
            }
        )
    report = {
        "releases": reports,
        "selection_reason": (
            "nearby 4.x formats are feasible diagnostic comparisons; "
            "real-world prevalence is unknown"
        ),
        "limitation": (
            "one controlled fixture per release does not establish compiler compatibility; "
            "exact production backend remains 4.5.8"
        ),
    }
    (root / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
