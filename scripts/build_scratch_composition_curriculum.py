"""Build reusable composition data with disjoint canonical structural partitions."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from train_scratch_raw_to_yara import load_examples  # noqa: E402

from yaradec.pipeline import recover_bytes  # noqa: E402
from yaradec.reconstruction.source import render_expression  # noqa: E402
from yaradec.scratch_model import resolved_instruction_evidence  # noqa: E402
from yaradec.training.dataset import enrich_dataset  # noqa: E402
from yaradec.training.generator import SyntheticExample, _source  # noqa: E402


def structural_key(condition: str) -> str:
    return re.sub(r"(?<![\w])-?\d+(?![\w])", "#", condition)


def split_for_key(key: str, development_keys: set[str]) -> str:
    if key in development_keys:
        return "train"
    bucket = int(hashlib.sha256(("composition-v1:" + key).encode()).hexdigest()[:8], 16) % 10
    return "valid" if bucket == 0 else "test" if bucket == 1 else "train"


def conditions(count: int, seed: int) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    rows = []
    for index in range(count):
        offset, other = rng.randrange(8), rng.randrange(8)
        value = rng.choice((1, 2, 3, 5, 7, 13, 29, 61, 127))
        mask = rng.choice((1, 3, 7, 15, 31))
        addend, factor = rng.randint(1, 7), rng.randint(2, 5)
        last = rng.randint(2, 7)
        size = rng.randint(16, 511)
        left, right = rng.choice(("uint8", "uint16")), rng.choice(("uint8", "uint16"))
        comparison = rng.choice(("==", "!=", "<", ">", "<=", ">="))
        boolean = rng.choice(("and", "or"))
        binary = rng.choice(("+", "-", "&", "|", "^"))
        quantifier = rng.choice(("any", "all"))
        choices = [
            (
                "two_reads_arithmetic",
                f"{left}({offset}) {binary} {right}({other}) {comparison} {value}",
            ),
            (
                "numeric_size_boolean",
                f"{left}({offset}) {comparison} {value} {boolean} filesize > {size}",
            ),
            (
                "mask_read_boolean",
                f"{left}({offset}) & {mask} == 1 {boolean} {right}({other}) {comparison} {value}",
            ),
            (
                "shift_read_boolean",
                f"{left}({offset}) >> {addend} {comparison} {mask} "
                f"{boolean} {right}({other}) == {value}",
            ),
            (
                "arithmetic_chain",
                f"({left}({offset}) {binary} {addend}) * {factor} {comparison} {value * factor}",
            ),
            (
                "range_arithmetic",
                f"for {quantifier} i in (0..{last}) : ({left}(i) & {mask} {comparison} 1)",
            ),
            (
                "range_comparison",
                f"for {quantifier} i in (0..{last}) : ({left}(i) {comparison} {value})",
            ),
            (
                "negated_boolean",
                f"not ({left}({offset}) {comparison} {value} {boolean} {right}({other}) == {mask})",
            ),
            (
                "size_arithmetic_boolean",
                f"filesize % {factor} == 1 {boolean} {left}({offset}) {comparison} {value}",
            ),
            ("read_comparison", f"{left}({offset}) {comparison} {right}({other})"),
            (
                "string_numeric_boolean",
                f"$a {boolean} ({left}({offset}) {comparison} {value} or #a > {mask})",
            ),
            ("string_range_boolean", f"$a in (0..{size}) {boolean} filesize >= {size + value}"),
            (
                "nested_boolean",
                f"({left}({offset}) {comparison} {value} or {right}({other}) == {mask}) "
                f"and filesize < {size}",
            ),
        ]
        rows.append(choices[index % len(choices)])
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-config", type=Path, required=True)
    parser.add_argument("--development-corpus", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=91027)
    parser.add_argument("--train-count", type=int, default=1536)
    parser.add_argument("--evaluation-count", type=int, default=96)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite {args.output}")
    config = json.loads(args.base_config.read_text())
    base = load_examples(config, ROOT, None)
    development = [
        json.loads(line)
        for line in (args.development_corpus / "dataset.jsonl").read_text().splitlines()
    ]
    development_keys = {structural_key(row["recovered_condition"]) for row in development}
    excluded_conditions = {e.expected.decode() for e in base if e.split != "train"}
    excluded_conditions.update(row["recovered_condition"] for row in development)
    base_evidence = {e.model_input for e in base}
    replay_structures = {structural_key(e.expected.decode()) for e in base if e.split == "train"}
    targets = {
        "train": args.train_count,
        "valid": args.evaluation_count,
        "test": args.evaluation_count,
    }
    selected: list[dict[str, object]] = []
    counts: Counter[str] = Counter()
    per_evidence: Counter[bytes] = Counter()
    assigned_evidence: dict[bytes, str] = {}
    shapes: dict[str, set[str]] = defaultdict(set)
    evidence_shapes: dict[str, set[str]] = defaultdict(set)
    seen_conditions: set[str] = set(excluded_conditions)
    rejections: Counter[str] = Counter()
    (args.output / "sources").mkdir(parents=True)
    (args.output / "compiled").mkdir()
    candidates = conditions(8192, args.seed)
    with tempfile.TemporaryDirectory(
        dir=ROOT / "build", prefix="composition-candidates-"
    ) as temporary:
        work = Path(temporary)
        (work / "sources").mkdir()
        (work / "compiled").mkdir()
        for index, (_, condition) in enumerate(candidates):
            identifier = f"Curriculum_{index:06d}"
            strings = [("$a", "local_curriculum_token")] if "$a" in condition else []
            (work / "sources" / f"{identifier}.yar").write_text(
                _source(identifier, strings, condition)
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
                f"{work}:/corpus",
                "yaradec-yara:4.5.8",
                "bash",
                "-lc",
                'set -euo pipefail; test "$(yarac --version)" = "4.5.8"; '
                'for source in /corpus/sources/*.yar; do name=$(basename "$source" .yar); '
                'yarac "$source" "/corpus/compiled/$name.yarc"; done',
            ],
            check=True,
        )
        for index, (family, condition) in enumerate(candidates):
            identifier = f"Curriculum_{index:06d}"
            path = work / "compiled" / f"{identifier}.yarc"
            compiled = path.read_bytes()
            recovery = recover_bytes(compiled)
            if not recovery.complete or recovery.outcomes[0].condition is None:
                rejections["deterministic_recovery_incomplete"] += 1
                continue
            expected = render_expression(recovery.outcomes[0].condition, boolean=True)
            if expected in seen_conditions:
                rejections["duplicate_or_excluded_condition"] += 1
                continue
            evidence, target, slots = resolved_instruction_evidence(compiled, expected)
            if len(evidence) + 1 > 2048 or len(target) + 1 > 192:
                rejections["runtime_length_limit"] += 1
                continue
            key = structural_key(expected)
            split = split_for_key(key, development_keys)
            if counts[split] >= targets[split]:
                continue
            if split != "train" and evidence in base_evidence:
                rejections["evaluation_evidence_in_replay"] += 1
                continue
            if split != "train" and key in replay_structures:
                rejections["evaluation_structure_in_replay"] += 1
                continue
            if evidence in assigned_evidence and assigned_evidence[evidence] != split:
                rejections["cross_partition_evidence_collision"] += 1
                continue
            if per_evidence[evidence] >= (3 if split == "train" else 1):
                continue
            row = SyntheticExample(
                identifier=identifier,
                seed=args.seed,
                index=index,
                difficulty=5,
                structure=family,
                split=split,
                condition=condition,
                source=(work / "sources" / f"{identifier}.yar").read_text(),
                targeted_samples_hex=("", "00" * 64, "ff" * 64),
            ).to_dict()
            row["structural_key"] = key
            row["evidence_sha256"] = hashlib.sha256(evidence).hexdigest()
            selected.append(row)
            seen_conditions.add(expected)
            counts[split] += 1
            per_evidence[evidence] += 1
            assigned_evidence[evidence] = split
            shapes[split].add(key)
            evidence_shapes[split].add(str(row["evidence_sha256"]))
            shutil.copy2(path, args.output / "compiled" / path.name)
            shutil.copy2(
                work / "sources" / f"{identifier}.yar",
                args.output / "sources" / f"{identifier}.yar",
            )
            if all(counts[name] == total for name, total in targets.items()):
                break
    if dict(counts) != targets:
        raise ValueError(f"insufficient unique curriculum examples: {counts}, expected {targets}")
    (args.output / "generation.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in selected)
    )
    quality = enrich_dataset(args.output, compiler_version="4.5.8")
    if quality["recovery_complete"] != len(selected) or quality["behaviorally_agreed"] != len(
        selected
    ):
        raise ValueError("curriculum failed deterministic or sampled behavioral checks")
    replay_ids = {e.identifier for e in base if e.split == "train"}
    original_rows = [
        json.loads(line) for line in (ROOT / config["dataset"]).read_text().splitlines()
    ]
    replay = [{**row, "split": "train"} for row in original_rows if row["identifier"] in replay_ids]
    (args.output / "replay-base.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in replay)
    )
    regression_ids = {e.identifier: e.split for e in base if e.split != "train"}
    regression = [
        {**row, "split": regression_ids[row["identifier"]]}
        for row in original_rows
        if row["identifier"] in regression_ids
    ]
    (args.output / "regression.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in regression)
    )
    (args.output / "regression-spec.json").write_text(
        json.dumps(
            {
                "schema": "yaradec.scratch-evaluation/v1",
                "name": "base-regression",
                "dataset": str(args.output / "regression.jsonl"),
                "compiled_directory": config["compiled_directory"],
                "split_strategy": "original",
            },
            indent=2,
        )
        + "\n"
    )
    report = {
        "schema": "yaradec.composition-curriculum/v1",
        "seed": args.seed,
        "selected": dict(counts),
        "replay_base_rows": len(replay),
        "canonical_structures": {split: len(values) for split, values in shapes.items()},
        "evidence_shapes": {split: len(values) for split, values in evidence_shapes.items()},
        "cross_split_structural_overlap": sum(
            len(shapes[a] & shapes[b])
            for a, b in (("train", "valid"), ("train", "test"), ("valid", "test"))
        ),
        "cross_split_evidence_overlap": sum(
            len(evidence_shapes[a] & evidence_shapes[b])
            for a, b in (("train", "valid"), ("train", "test"), ("valid", "test"))
        ),
        "excluded_development_conditions": len(development),
        "rejections": dict(rejections),
        "training_authorized": True,
        "pretrained_material": False,
        "evaluation_scope": "new operator/type compositions; not an external-user corpus",
        "quality": quality,
    }
    (args.output / "coverage.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
