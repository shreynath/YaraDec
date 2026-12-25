"""Explicitly typed public C API experiments, separate from CLI inference."""

import json
import shlex
import subprocess
from pathlib import Path

from yaradec.verification.environment_compare import compare_environment

OUT = Path("build/phase22/external-controls")
COMMITS = {
    "4.5.2": "688268d83983a0d61bb68ef3d8dfd28102b7d1b4",
    "4.5.8": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
}


def main():
    records = []
    for version, commit in COMMITS.items():
        jobs = []
        shell = [
            "cc -std=c11 -Wall -Wextra -Werror /scripts/phase22_external_scan.c "
            f"-lyara -o /work/typed-{version}"
        ]
        for kind, positive, negative in [
            ("string", "yes", ""),
            ("boolean", True, False),
            ("integer", 7, 0),
            ("float", 1.5, 0.0),
        ]:
            pos, neg = {"type": kind, "value": positive}, {"type": kind, "value": negative}
            bad = (
                {"type": "integer", "value": 7}
                if kind == "string"
                else {"type": "string", "value": "7"}
            )
            cases = [
                ("defaults", None, None),
                ("matching_positive", pos, pos),
                ("matching_negative", neg, neg),
                ("different", pos, neg),
                ("missing_one", pos, None),
                ("wrong_type", bad, bad),
                ("malformed", {"type": "integer", "value": "invalid"}, None),
            ]
            for case, left, right in cases:
                stem = f"{version}-{kind}-{case}"
                job = {
                    "version": version,
                    "commit": commit,
                    "type": kind,
                    "case": case,
                    "assignments": {"left": left, "right": right},
                    "stem": stem,
                }
                jobs.append(job)
                for side, override in (("left", left), ("right", right)):
                    args = [f"/work/typed-{version}", f"/work/{version}-{kind}-{side}.yarc"]
                    if override:
                        value = override["value"]
                        text = str(value).lower() if type(value) is bool else str(value)
                        args += [override["type"], text]
                    shell.append(
                        shlex.join(args) + " > " + shlex.quote(f"/work/{stem}-{side}.json")
                    )
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--memory",
                "512m",
                "--pids-limit",
                "64",
                "-v",
                f"{OUT.resolve()}:/work",
                "-v",
                f"{Path('scripts').resolve()}:/scripts:ro",
                "--entrypoint",
                "sh",
                "yaradec-yara:" + version,
                "-ec",
                "\n".join(shell),
            ],
            check=True,
            capture_output=True,
            timeout=90,
        )
        for job in jobs:
            configs = []
            for side in ("left", "right"):
                assignment = job["assignments"][side]
                configs.append(
                    {
                        "engine": {"version": version, "commit": commit},
                        "scanner_flags": {
                            "fast_mode": False,
                            "timeout_seconds": 0,
                            "process_memory": False,
                        },
                        "module_configuration": {},
                        "overrides": {"ext": assignment} if assignment else {},
                    }
                )
            job["comparison"] = compare_environment(
                OUT / f"{version}-{job['type']}-left.yarc",
                OUT / f"{version}-{job['type']}-right.yarc",
                left_config=configs[0],
                right_config=configs[1],
            )
            job["native"] = {
                side: json.loads((OUT / f"{job['stem']}-{side}.json").read_text())
                for side in ("left", "right")
            }
            records.append(job)
    result = {
        "schema": "yaradec.typed-runtime-overrides/v1",
        "records": records,
        "controlled_benign": True,
        "settings": "empty sample, flags 0, timeout 0; explicit typed APIs",
        "scope": "56 paired assignments; not all possible external environments",
    }
    (OUT / "typed-runtime-overrides.json").write_text(json.dumps(result, indent=2) + "\n")
    print(len(records), "paired explicitly typed observations")


if __name__ == "__main__":
    main()
