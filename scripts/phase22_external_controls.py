"""Exact-version benign controls preserving the external-default counterexample."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from yaradec.binary.parser import parse_compiled_file
from yaradec.binary.structures import decode_ruleset
from yaradec.verification.ruleset_diff import compare_rules

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase22/external-controls"
CASES = [
    ("string", '"yes"', "yes", ""),
    ("integer", "7", "7", "0"),
    ("boolean", "true", "true", "false"),
    ("float", "1.5", "1.5", "0.0"),
]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "sample.bin").write_bytes(b"benign")
    records = []
    for version in ("4.5.2", "4.5.8"):
        base = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{OUT}:/work",
            "-v",
            f"{ROOT}/scripts:/scripts:ro",
        ]
        image = "yaradec-yara:" + version

        def run(args: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [*base, "--entrypoint", args[0], image, *args[1:]],
                capture_output=True,
                text=True,
                timeout=60,
            )

        build = run(
            ["gcc", "/scripts/phase19_nscompile.c", "-o", "/work/nscompile-" + version, "-lyara"]
        )
        assert build.returncode == 0, build.stderr
        for kind, literal, left_default, right_default in CASES:
            stem = version + "-" + kind
            (OUT / (stem + ".yar")).write_text(
                "rule Default_Control { condition: "
                + ("ext" if kind == "boolean" else "ext == " + literal)
                + " }\n"
            )
            (OUT / (stem + ".tsv")).write_text("default\t/work/" + stem + ".yar\n")
            pair = []
            for side, default in [("left", left_default), ("right", right_default)]:
                name = stem + "-" + side
                (OUT / (name + ".defines")).write_text(kind + "\text\t" + default + "\n")
                result = run(
                    [
                        "/work/nscompile-" + version,
                        "/work/" + name + ".yarc",
                        "/work/" + stem + ".tsv",
                        "/work/" + name + ".defines",
                    ]
                )
                assert result.returncode == 0, result.stderr
                arena = parse_compiled_file((OUT / (name + ".yarc")).read_bytes())
                pair.append((arena, decode_ruleset(arena, retain_pattern_evidence=False)))
            rows = compare_rules(*pair[0], *pair[1])
            assert rows[0].status == "exact"
            observations = []
            for label, assignments in [
                ("defaults", [None, None]),
                ("same_positive", [left_default, left_default]),
                ("same_negative", [right_default, right_default]),
                ("different", [left_default, right_default]),
                ("missing_one", [left_default, None]),
                ("type_mismatch", ["not-a-number" if kind != "string" else "7"] * 2),
            ]:
                scans = []
                for side, value in zip(["left", "right"], assignments, strict=True):
                    args = ["yara", "-C"]
                    if value is not None:
                        args += ["-d", "ext=" + value]
                    args += ["/work/" + stem + "-" + side + ".yarc", "/work/sample.bin"]
                    result = run(args)
                    scans.append(
                        {
                            "side": side,
                            "override": None if value is None else {"ext": value},
                            "command": args,
                            "returncode": result.returncode,
                            "stdout": result.stdout,
                            "stderr": result.stderr,
                        }
                    )
                observations.append(
                    {
                        "case": label,
                        "scans": scans,
                        "agreement": scans[0]["returncode"] == scans[1]["returncode"] == 0
                        and scans[0]["stdout"] == scans[1]["stdout"],
                    }
                )
            assert not observations[0]["agreement"]
            records.append(
                {
                    "version": version,
                    "type": kind,
                    "stem": stem,
                    "condition": literal,
                    "serialized_defaults": [left_default, right_default],
                    "historical_rule_body_status": rows[0].status,
                    "observations": observations,
                    "flags": {"fast": False},
                    "scope": "project-owned benign source; exact compiler/native CLI",
                }
            )
    (OUT / "counterexamples.json").write_text(
        json.dumps(
            {
                "schema": "yaradec.phase22-default-controls/v1",
                "records": records,
                "untrusted_artifacts_loaded": False,
            },
            indent=2,
        )
        + "\n"
    )
    print(
        json.dumps(
            {
                "counterexamples": len(records),
                "paired_observations": sum(len(r["observations"]) for r in records),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
