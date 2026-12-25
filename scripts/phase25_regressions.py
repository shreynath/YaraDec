"""Re-execute pinned upstream tests without rewriting historical evidence or source."""

import json
import subprocess
from pathlib import Path

OUT = Path("build/phase25/toolchains")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    for version, commit in [
        ("4.5.2", "688268d83983a0d61bb68ef3d8dfd28102b7d1b4"),
        ("4.5.8", "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"),
        ("4.2.0", "136794355c51242b595af42309a234846d534e8b"),
    ]:
        command = ["docker", "run", "--rm", "--network", "none"]
        if version == "4.2.0":
            command += ["-v", "yaradec-phase23-upstream420:/research"]
            image = "yaradec-yara:4.2.0-phase22"
            source = "/research/yara420"
        else:
            image = "yaradec-yara:" + version
            source = "/src/yara"
        # Force tests, not just a successful cached make result.
        script = (
            f'test "$(git -C {source} rev-parse HEAD)" = {commit} && cd {source} '
            "&& rm -f test-*.log test-*.trs test-suite.log && make check"
        )
        command += [image, "sh", "-ec", script]
        with (OUT / (version + ".log")).open("w") as log:
            result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=240)
        rows.append(
            {
                "version": version,
                "commit": commit,
                "returncode": result.returncode,
                "log": version + ".log",
            }
        )
    (OUT / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    print(rows)


if __name__ == "__main__":
    main()
