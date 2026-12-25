"""Compare untouched 4.2.0 process scans on overlay and disk-backed storage."""

import json
import subprocess
from pathlib import Path

OUT = Path("build/phase23/legacy")
IMAGE = "yaradec-yara:4.2.0-phase22"


def main():
    records = []
    for volume in (False, True):
        command = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{Path('native').resolve()}:/source:ro",
        ]
        if volume:
            command += ["-v", "yaradec-phase23-upstream420:/research"]
        command += [
            IMAGE,
            "sh",
            "-ec",
            "cc -O2 -Wall -Wextra -Werror -I/opt/yara420/include /source/legacy_process_repro.c "
            "-L/opt/yara420/lib -lyara -o /tmp/repro; "
            + ("cd /research/yara420; " if volume else "cd /src/yara420; ")
            + "/tmp/repro /src/yara420/tests/mapper open; "
            "/tmp/repro /src/yara420/tests/mapper patch",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        result.check_returncode()
        observations = [
            json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")
        ]
        records.append(
            {
                "storage": "disk_volume" if volume else "overlay",
                "command": command,
                "observations": observations,
                "stderr": result.stderr,
            }
        )
    assert records[0]["observations"][0]["matched"] == 0
    assert records[0]["observations"][1]["matched"] == 1
    assert all(x["matched"] == 1 for x in records[1]["observations"])
    (OUT / "minimal-reproducer.json").write_text(json.dumps(records, indent=2) + "\n")
    print([(r["storage"], r["observations"]) for r in records])


if __name__ == "__main__":
    main()
