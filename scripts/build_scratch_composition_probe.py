"""Freeze a small project-authored composition challenge, excluded from training."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from yaradec.training.dataset import enrich_dataset  # noqa: E402
from yaradec.training.generator import SyntheticExample, _source  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(f"refusing to overwrite {output}")
    (output / "sources").mkdir(parents=True)
    (output / "compiled").mkdir()
    rows = []
    for offset, value, mask in ((2, 13, 7), (5, 29, 3)):
        conditions = [
            ("two_reads_add", f"uint8({offset}) + uint8({offset + 1}) == {value}"),
            ("numeric_and_size", f"uint16({offset}) < {value} and filesize > {value + 5}"),
            ("mask_or_read", f"uint8({offset}) & {mask} == 1 or uint8({offset + 1}) == {value}"),
            ("shift_and_read", f"uint8({offset}) >> 1 == {mask} and uint8(0) == {value}"),
            ("arithmetic_chain", f"(uint8({offset}) + {mask}) * 2 == {value * 2}"),
            ("range_mask", f"for any i in (0..{offset}) : (uint8(i) & {mask} == 1)"),
            ("range_all", f"for all i in (0..{offset}) : (uint8(i) != {value})"),
            ("read_negation", f"not (uint8({offset}) == {value} or uint16(0) == {mask})"),
            ("filesize_modulo", f"filesize % {mask} == 1 and uint8(0) == {value}"),
            ("read_comparison", f"uint8({offset}) == uint8({offset + 1})"),
            ("string_numeric_mix", f"$a and (uint8({offset}) == {value} or #a > {mask})"),
            ("string_range_mix", f"$a in (0..{value}) and filesize >= {value + 5}"),
        ]
        for structure, condition in conditions:
            index = len(rows)
            identifier = f"Composition_{index:04d}"
            strings = [("$a", "project_authored_probe")] if "$a" in condition else []
            source = _source(identifier, strings, condition)
            (output / "sources" / f"{identifier}.yar").write_text(source)
            rows.append(
                SyntheticExample(
                    identifier=identifier,
                    seed=0,
                    index=index,
                    difficulty=5,
                    structure=structure,
                    split="test",
                    condition=condition,
                    source=source,
                    targeted_samples_hex=("", "00", "00" * 64),
                ).to_dict()
            )
    (output / "generation.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows)
    )
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/arm64",
            "--network",
            "none",
            "--volume",
            f"{output}:/corpus",
            "yaradec-yara:4.5.8",
            "bash",
            "-lc",
            'set -euo pipefail; test "$(yarac --version)" = "4.5.8"; '
            'for source in /corpus/sources/*.yar; do name=$(basename "$source" .yar); '
            'yarac "$source" "/corpus/compiled/$name.yarc"; done',
        ],
        check=True,
        text=True,
    )
    quality = enrich_dataset(output, compiler_version="4.5.8")
    if quality["recovery_complete"] != len(rows) or quality["behaviorally_agreed"] != len(rows):
        raise ValueError("composition controls failed deterministic verification")
    (output / "provenance.json").write_text(
        json.dumps(
            {
                "schema": "yaradec.composition-probe/v1",
                "records": len(rows),
                "purpose": "source-hidden evaluation on new compositions; not training data",
                "training_authorized": False,
                "limits": "small project-authored challenge, not production evidence",
                "compiler_version": "4.5.8",
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps(quality, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
