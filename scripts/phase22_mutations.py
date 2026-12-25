"""Bounded directed mutations against independently compiled benign fixtures."""

import json
import struct
import subprocess
from pathlib import Path

from yaradec.binary.parser import parse_compiled_file
from yaradec.disassembler.decoder import disassemble
from yaradec.verification.claims import compare_artifacts
from yaradec.verification.independent_arena import CheckError, check

OUT = Path("build/phase22/mutations")
CASES = {
    "condition_constant": (
        "rule R {condition: filesize == 1}",
        "rule R {condition: filesize == 2}",
    ),
    "module_reference": (
        'import "math" rule R {condition: math.abs(1)==1}',
        'import "math" rule R {condition: math.min(1,2)==1}',
    ),
    "pattern_flag": (
        'rule R {strings:$a="a" condition:$a}',
        'rule R {strings:$a="a" nocase condition:$a}',
    ),
    "match_offset": (
        'rule R {strings:$a="a" condition:@a==1}',
        'rule R {strings:$a="a" condition:@a==2}',
    ),
    "match_length": (
        'rule R {strings:$a="a" condition:!a==1}',
        'rule R {strings:$a="a" condition:!a==2}',
    ),
    "rule_reference": (
        "rule B {condition:true} rule R {condition:B}",
        "rule B {condition:true} rule R {condition:R}",
    ),
    "branch_target": (
        "rule R {condition:filesize==1 or filesize==2}",
        "rule R {condition:filesize==1 or filesize==2}",
    ),
}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, sources in CASES.items():
        for side, source in zip(("left", "right"), sources):
            (OUT / f"{name}-{side}.yar").write_text(source)
    results = []
    for version in ("4.5.2", "4.5.8"):
        folder = OUT / version
        folder.mkdir(exist_ok=True)
        command = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{OUT.resolve()}:/work",
            "--entrypoint",
            "sh",
            "yaradec-yara:" + version,
            "-c",
            'for source in /work/*.yar; do name=$(basename "$source" .yar); '
            f'yarac "$source" "/work/{version}/$name.yarc" || exit; done',
        ]
        subprocess.run(command, check=True, capture_output=True, timeout=60)
        (folder / "compile-command.json").write_text(json.dumps(command) + "\n")
        path = folder / "branch_target-right.yarc"
        data = bytearray(path.read_bytes())
        arena = parse_compiled_file(bytes(data))
        jump = next(i for i in disassemble(arena) if i.name == "OP_JTRUE")
        code_base = struct.unpack_from("<Q", data, 6 + 6 * 12)[0]
        struct.pack_into("<i", data, code_base + jump.offset + 1, 2**30)
        path.write_bytes(data)
        for name in CASES:
            a, b = folder / f"{name}-left.yarc", folder / f"{name}-right.yarc"
            try:
                ca, cb = check(a), check(b)
                detected = (
                    ca["selected_structure_sha256"] != cb["selected_structure_sha256"]
                    or ca["condition_sha256"] != cb["condition_sha256"]
                )
                independent = "DETECTED" if detected else "OUTSIDE_SELECTED_PROPERTIES"
            except CheckError as exc:
                independent = "REJECTED: " + str(exc)
            try:
                claim = compare_artifacts(a, b)
                scoped = [
                    {k: r[k] for k in ("identifier", "rule_body_structure", "raw_reasons")}
                    for r in claim["rules"]
                ]
            except Exception as exc:
                scoped = [{"rejected": type(exc).__name__, "message": str(exc)}]
            results.append(
                {
                    "version": version,
                    "mutation": name,
                    "independent_checker": independent,
                    "scoped_comparator": scoped,
                }
            )
    report = {
        "schema": "yaradec.phase22-mutations/v1",
        "records": results,
        "additional_directed_tests": (
            "tests/test_phase22_environment.py: external defaults/types, namespace, "
            "module import and scanner configuration"
        ),
        "scope": (
            "independent checker covers selected raw structure/condition bytes; "
            "external reader adds dereferenced typed globals; no exhaustive "
            "mutation or universal semantics claim"
        ),
        "runtime_behavior_counterexamples": "build/phase22/external-controls/counterexamples.json",
    }
    (OUT / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    assert all(r["independent_checker"] != "OUTSIDE_SELECTED_PROPERTIES" for r in results)
    print("14/14 directed exact-version mutation changes detected or rejected")


if __name__ == "__main__":
    main()
