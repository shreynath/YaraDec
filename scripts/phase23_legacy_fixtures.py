"""Controlled historical fixtures, separated from the PackGenome evaluation."""

import json
import subprocess
from pathlib import Path

from yaradec.legacy.v19 import recover

OUT = Path("build/phase23/legacy/fixtures")
CONTROLS = {
    "boolean": 'rule Boolean : benign {meta:label="control" count=7 enabled=true condition:true}',
    "numeric": "rule Numeric {condition:filesize + 11 > 47 and uint16(0) == 23117}",
    "literal": (
        'rule Literal {strings:$a="benign" ascii wide nocase fullword condition:$a and #a >= 1}'
    ),
    "regex": "rule Regex {strings:$a=/be[nm]ign[0-9]{2}/ condition:$a}",
    "hex": "rule Hex {strings:$a={ 42 45 [2-4] (4E | 4D) 47 } condition:$a}",
    "quantifier": 'rule Quantifier {strings:$a="alpha" $b="beta" condition:all of them}',
    "reference": "private rule A {condition:filesize > 19} rule B {condition:A}",
    "module": 'import "math"\nimport "pe"\nrule Module {condition:math.abs(-9)==9 and pe.is_pe}',
    "external": (
        'rule External {condition:ext_i == 37 and ext_s == "chosen" and ext_b and ext_f > 2.0}'
    ),
    "zero_quantifier": 'rule Zero {strings:$a="alpha" condition:0 of them}',
    "loop": "rule Loop {condition:for any i in (1..3):(uint8(i)==17)}",
}
DEFINES = "integer\text_i\t37\nstring\text_s\tchosen\nboolean\text_b\ttrue\nfloat\text_f\t2.5\n"


def compile_files(stems):
    if not stems:
        return
    args = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{OUT.resolve()}:/work",
        "-v",
        f"{Path('scripts').resolve()}:/scripts:ro",
        "yaradec-yara:4.2.0-phase22",
        "sh",
        "-ec",
        (
            "cc -O2 -I/opt/yara420/include /scripts/phase19_nscompile.c -L/opt/ya"
            "ra420/lib -lyara -o /tmp/nscompile; "
        )
        + "; ".join(
            f"/tmp/nscompile /work/{s}.yarc /work/{s}.tsv /work/defines.tsv" for s in stems
        ),
    ]
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    (
        OUT
        / ("compile-" + ("recovered" if stems[0].endswith("-recovered") else "original") + ".log")
    ).write_text(result.stdout + result.stderr)
    result.check_returncode()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "defines.tsv").write_text(DEFINES)
    for stem, source in CONTROLS.items():
        (OUT / (stem + ".yar")).write_text(source + "\n")
        (OUT / (stem + ".tsv")).write_text(f"control\t/work/{stem}.yar\n")
    for name in ("alpha", "beta"):
        (OUT / (name + ".yar")).write_text(
            "rule Same {condition:filesize > " + ("7" if name == "alpha" else "19") + "}\n"
        )
    (OUT / "namespaces.tsv").write_text("alpha\t/work/alpha.yar\nbeta\t/work/beta.yar\n")
    stems = [*CONTROLS, "namespaces"]
    compile_files(stems)
    report = []
    outputs = []
    for stem in stems:
        recovery = recover((OUT / (stem + ".yarc")).read_bytes())
        record = {
            "fixture": stem,
            "arena": recovery.arena.version,
            "rules": len(recovery.outcomes),
            "supported": sum(r.supported for r in recovery.outcomes),
            "reasons": [r.reason for r in recovery.outcomes if not r.supported],
        }
        if recovery.complete:
            entries = []
            for namespace, source in recovery.source_bundle().items():
                name = stem + "-recovered-" + namespace + ".yar"
                (OUT / name).write_text(source)
                entries.append(f"{namespace}\t/work/{name}\n")
            (OUT / (stem + "-recovered.tsv")).write_text("".join(entries))
            outputs.append(stem + "-recovered")
        report.append(record)
    compile_files(outputs)
    (OUT / "recovery.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report)


if __name__ == "__main__":
    main()
