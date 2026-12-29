"""Build a reusable, pinned-compiler operand supplement without moving held-out rows."""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from train_scratch_raw_to_yara import load_examples  # noqa: E402

from yaradec.pipeline import recover_bytes  # noqa: E402
from yaradec.reconstruction.source import render_expression  # noqa: E402
from yaradec.scratch_model import resolved_instruction_evidence  # noqa: E402
from yaradec.training.dataset import enrich_dataset  # noqa: E402
from yaradec.training.generator import SyntheticExample, _source  # noqa: E402


def candidate_conditions() -> list[tuple[str, str]]:
    """Enumerate numeric relationships independently of observed model mistakes."""
    conditions: list[tuple[str, str]] = []
    operators = {
        "bitwise_mask": "&",
        "bitwise_or": "|",
        "bitwise_xor": "^",
        "shift_left": "<<",
        "shift_right": ">>",
        "multiplication": "*",
        "division": "\\",
        "integer_modulo": "%",
    }
    for structure, operator in operators.items():
        for offset, operand, result in itertools.product(
            (0, 1, 2, 3, 7), (1, 2, 3, 7), (0, 1, 2, 3, 7, 257)
        ):
            conditions.append((structure, f"uint8({offset}) {operator} {operand} == {result}"))
    for offset, value, addend, result in itertools.product(
        (0, 1, 2, 3), (1, 2, 3), (1, 2, 3), (2, 3, 7, 257, 52241)
    ):
        conditions.append(
            (
                "numeric_and",
                f"uint8({offset}) == {value} and uint16(0) + {addend} == {result}",
            )
        )
    for offset, value, word in itertools.product((0, 1, 2, 3), (1, 2, 3), (1, 2, 3, 257)):
        conditions.append(("numeric_or", f"uint8({offset}) == {value} or uint16be(0) == {word}"))
    for last, value in itertools.product((1, 2, 3, 7), (0, 1, 2, 3, 7, 127)):
        conditions.append(
            (
                "integer_range_iteration",
                f"for any i in (0..{last}) : (uint8(i) == {value})",
            )
        )
    return conditions


def coverage(examples: list[Any]) -> dict[str, Any]:
    train_shapes = {
        hashlib.sha256(e.model_input).hexdigest() for e in examples if e.split == "train"
    }
    targets: dict[bytes, set[bytes]] = {}
    for example in examples:
        targets.setdefault(example.model_input, set()).add(example.target)
    report: dict[str, Any] = {
        "training_shapes": len(train_shapes),
        "conflicting_evidence_targets": sum(len(values) > 1 for values in targets.values()),
        "splits": {},
    }
    for split in ("train", "valid", "test"):
        selected = [e for e in examples if e.split == split]
        shapes = {hashlib.sha256(e.model_input).hexdigest() for e in selected}
        missing = [
            e for e in selected if hashlib.sha256(e.model_input).hexdigest() not in train_shapes
        ]
        report["splits"][split] = {
            "rows": len(selected),
            "unique_shapes": len(shapes),
            "shapes_absent_from_training": len(shapes - train_shapes),
            "examples_absent_from_training": [
                {
                    "identifier": e.identifier,
                    "structure": e.structure,
                    "evidence_sha256": hashlib.sha256(e.model_input).hexdigest(),
                }
                for e in missing
            ],
        }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--examples-per-shape", type=int, default=3)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite {args.output}")
    if not 1 <= args.examples_per_shape <= 8:
        raise ValueError("examples per shape must be between one and eight")
    config = json.loads(args.base_config.read_text())
    base = load_examples(config, ROOT, None)
    base_counts = Counter(e.model_input for e in base if e.split == "train")
    held_out = {e.expected for e in base if e.split != "train"}
    seen_conditions = {e.expected for e in base}
    kept_counts: Counter[bytes] = Counter()
    selected: list[dict[str, Any]] = []
    args.output.mkdir(parents=True)
    (args.output / "sources").mkdir()
    (args.output / "compiled").mkdir()
    with tempfile.TemporaryDirectory(dir=ROOT / "build", prefix="operand-candidates-") as directory:
        temporary = Path(directory)
        (temporary / "sources").mkdir()
        (temporary / "compiled").mkdir()
        candidates = candidate_conditions()
        for index, (_, condition) in enumerate(candidates):
            identifier = f"Operands_{index:06d}"
            (temporary / "sources" / f"{identifier}.yar").write_text(
                _source(identifier, [], condition)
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
                f"{temporary}:/corpus",
                "yaradec-yara:4.5.8",
                "bash",
                "-lc",
                'set -euo pipefail; test "$(yarac --version)" = "4.5.8"; '
                'for source in /corpus/sources/*.yar; do name=$(basename "$source" .yar); '
                'yarac "$source" "/corpus/compiled/$name.yarc"; done',
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        for index, (structure, condition) in enumerate(candidates):
            identifier = f"Operands_{index:06d}"
            compiled_path = temporary / "compiled" / f"{identifier}.yarc"
            compiled = compiled_path.read_bytes()
            recovery = recover_bytes(compiled)
            if not recovery.complete or recovery.outcomes[0].condition is None:
                raise ValueError(f"incomplete candidate recovery: {identifier}")
            expected = render_expression(recovery.outcomes[0].condition, boolean=True).encode()
            if expected in held_out or expected in seen_conditions:
                continue
            evidence, _, _ = resolved_instruction_evidence(compiled, expected.decode())
            if base_counts[evidence] >= 8 or kept_counts[evidence] >= args.examples_per_shape:
                continue
            kept_counts[evidence] += 1
            seen_conditions.add(expected)
            source_path = temporary / "sources" / f"{identifier}.yar"
            row = SyntheticExample(
                identifier=identifier,
                seed=0,
                index=index,
                difficulty=3,
                structure=structure,
                split="train",
                condition=condition,
                source=source_path.read_text(),
                targeted_samples_hex=(),
            ).to_dict()
            row["evidence_sha256"] = hashlib.sha256(evidence).hexdigest()
            selected.append(row)
            shutil.copy2(source_path, args.output / "sources" / source_path.name)
            shutil.copy2(compiled_path, args.output / "compiled" / compiled_path.name)
    (args.output / "generation.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in selected)
    )
    quality = enrich_dataset(args.output, compiler_version="4.5.8")
    if quality["recovery_complete"] != len(selected) or quality["behaviorally_agreed"] != len(
        selected
    ):
        raise ValueError("supplement failed deterministic recovery or sampled behavioral checks")
    addition = {
        "dataset": str(args.output / "dataset.jsonl"),
        "compiled_directory": str(args.output / "compiled"),
    }
    combined = load_examples({**config, "training_supplements": [addition]}, ROOT, None)
    report = {
        "schema": "yaradec.operand-supplement/v1",
        "candidate_count": len(candidates),
        "selected_count": len(selected),
        "selected_shapes": len(kept_counts),
        "base_dataset_sha256": hashlib.sha256((ROOT / config["dataset"]).read_bytes()).hexdigest(),
        "training_authorized": True,
        "authorization": "user request to continue local scratch-model training",
        "evaluation_scope": "development adaptation; existing held-out rows unchanged",
        "selection": "enumerated operand relations; up to three distinct conditions per rare shape",
        "before": coverage(base),
        "after": coverage(combined),
        "quality": quality,
    }
    (args.output / "coverage.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
