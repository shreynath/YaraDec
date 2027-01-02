"""Build one reusable alias/comparison supplement with explicit evaluation exclusions."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]

from build_scratch_composition_curriculum import split_for_key, structural_key  # noqa: E402
from train_scratch_raw_to_yara import load_examples  # noqa: E402

from yaradec.pipeline import recover_bytes  # noqa: E402
from yaradec.reconstruction.source import render_expression  # noqa: E402
from yaradec.scratch_model import resolved_instruction_evidence  # noqa: E402
from yaradec.training.dataset import enrich_dataset  # noqa: E402
from yaradec.training.decoding_constraints import validate_target_coverage  # noqa: E402
from yaradec.training.generator import SyntheticExample, _source  # noqa: E402
from yaradec.training.input_tokens import encode_evidence  # noqa: E402
from yaradec.training.target_tokens import encode_target  # noqa: E402

LIMITS = {
    "nested_boolean": 192,
    "shift_read_boolean": 128,
    "mask_read_boolean": 96,
    "numeric_size_boolean": 64,
    "string_range_boolean": 64,
}


def candidates(seed: int, count: int = 4096) -> list[tuple[str, str]]:
    """Enumerate paired operator contrasts, independent of benchmark answers."""
    rng = random.Random(seed)
    rows = []
    signs = ("==", "!=", "<", ">", "<=", ">=")
    for index in range(count):
        family = list(LIMITS)[index % len(LIMITS)]
        a, b = rng.randrange(8), rng.randrange(8)
        # Intentional aliases cover offset/value and cross-read operand reuse.
        value = rng.choice((a, b, rng.randrange(1, 128)))
        mask = rng.choice((a, b, 1, 3, 7, 15, 31))
        shift, size = rng.randrange(1, 5), rng.randrange(16, 512)
        left, right = rng.choice(("uint8", "uint16")), rng.choice(("uint8", "uint16"))
        inner, outer = rng.choice(("and", "or")), rng.choice(("and", "or"))
        sign = rng.randrange(len(signs))
        for comparison in (signs[sign], signs[(sign + 1) % len(signs)]):
            condition = {
                "nested_boolean": (
                    f"({left}({a}) {comparison} {value} {inner} {right}({b}) == {mask}) "
                    f"{outer} filesize < {size}"
                ),
                "shift_read_boolean": (
                    f"{left}({a}) >> {shift} {comparison} {mask} {inner} {right}({b}) == {value}"
                ),
                "mask_read_boolean": (
                    f"{left}({a}) & {mask} == 1 {inner} {right}({b}) {comparison} {value}"
                ),
                "numeric_size_boolean": (
                    f"{left}({a}) {comparison} {value} {inner} filesize > {size}"
                ),
                "string_range_boolean": (
                    f"$a in (0..{size}) {inner} filesize {comparison} {size + max(1, value)}"
                ),
            }[family]
            rows.append((family, condition))
    return rows


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-config", type=Path, required=True)
    parser.add_argument("--regression-spec", type=Path, required=True)
    parser.add_argument("--probe-corpus", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=91901)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite immutable corpus: {args.output}")
    config = json.loads(args.base_config.read_text())
    base = load_examples(config, ROOT, None)
    spec = json.loads(args.regression_spec.read_text())
    regression = load_examples({**config, **spec, "training_supplements": []}, ROOT, None)
    probe = load_examples(
        {
            **config,
            "dataset": str(args.probe_corpus / "dataset.jsonl"),
            "compiled_directory": str(args.probe_corpus / "compiled"),
            "training_supplements": [],
            "split_strategy": "original",
        },
        ROOT,
        None,
    )
    held_out = [e for e in base + regression if e.split != "train"] + probe
    excluded_conditions = {e.expected.decode() for e in held_out}
    excluded_keys = {structural_key(e.expected.decode()) for e in held_out}
    excluded_evidence = {e.model_input for e in held_out}
    seen_conditions = {e.expected.decode() for e in base + regression + probe}
    # Repeated training evidence is allowed only in bounded quantities; held-out
    # evidence is forbidden even when its literal condition differs.
    prior_counts = Counter(e.model_input for e in base if e.split == "train")
    kept_evidence: Counter[bytes] = Counter()
    family_counts: Counter[str] = Counter()
    rejections: Counter[str] = Counter()
    selected = []
    training = config["training"]
    generated = candidates(args.seed)
    args.output.mkdir(parents=True)
    (args.output / "sources").mkdir()
    (args.output / "compiled").mkdir()
    compiler_id = subprocess.check_output(
        ["docker", "image", "inspect", "yaradec-yara:4.5.8", "--format", "{{.Id}}"], text=True
    ).strip()
    with tempfile.TemporaryDirectory(dir=ROOT / "build", prefix="alias-candidates-") as temp:
        work = Path(temp)
        (work / "sources").mkdir()
        (work / "compiled").mkdir()
        for i, (_, condition) in enumerate(generated):
            identifier = f"Alias_{i:06d}"
            strings = [("$a", "local_alias_token")] if "$a" in condition else []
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
                compiler_id,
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
        for i, (family, condition) in enumerate(generated):
            if family_counts[family] >= LIMITS[family]:
                continue
            identifier = f"Alias_{i:06d}"
            compiled_path = work / "compiled" / f"{identifier}.yarc"
            compiled = compiled_path.read_bytes()
            recovery = recover_bytes(compiled)
            if not recovery.complete or recovery.outcomes[0].condition is None:
                rejections["incomplete_recovery"] += 1
                continue
            expected = render_expression(recovery.outcomes[0].condition, boolean=True)
            key = structural_key(expected)
            if expected in excluded_conditions or key in excluded_keys:
                rejections["evaluation_condition_or_structure"] += 1
                continue
            if split_for_key(key, set()) != "train":
                rejections["non_training_hash_partition"] += 1
                continue
            if expected in seen_conditions:
                rejections["duplicate_condition"] += 1
                continue
            raw_evidence, raw_target, _ = resolved_instruction_evidence(compiled, expected)
            evidence = encode_evidence(raw_evidence, training["input_tokenization"])
            target = encode_target(raw_target, training["target_tokenization"])
            if evidence in excluded_evidence:
                rejections["evaluation_evidence"] += 1
                continue
            if prior_counts[evidence] >= 4 or kept_evidence[evidence] >= 2:
                rejections["evidence_repetition_limit"] += 1
                continue
            if (
                len(evidence) + 1 > training["max_input_bytes"]
                or len(target) + 1 > training["max_target_bytes"]
            ):
                rejections["runtime_length_limit"] += 1
                continue
            validate_target_coverage(evidence, target, training)
            source_path = work / "sources" / f"{identifier}.yar"
            row = SyntheticExample(
                identifier=identifier,
                seed=args.seed,
                index=i,
                difficulty=3,
                structure=family,
                split="train",
                condition=condition,
                source=source_path.read_text(),
                targeted_samples_hex=(),
            ).to_dict()
            row["contrast_pair"] = i // 2
            row["evidence_sha256"] = hashlib.sha256(evidence).hexdigest()
            row["canonical_structural_key"] = key
            selected.append(row)
            seen_conditions.add(expected)
            kept_evidence[evidence] += 1
            family_counts[family] += 1
            shutil.copy2(source_path, args.output / "sources" / source_path.name)
            shutil.copy2(compiled_path, args.output / "compiled" / compiled_path.name)
    if family_counts["nested_boolean"] < 128 or len(selected) < 384:
        raise ValueError(f"insufficient distinct training coverage: {dict(family_counts)}")
    (args.output / "generation.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in selected)
    )
    quality = enrich_dataset(args.output, compiler_version="4.5.8")
    if quality["recovery_complete"] != len(selected) or quality["behaviorally_agreed"] != len(
        selected
    ):
        raise ValueError("supplement failed recovery or sampled behavioral agreement")
    addition = {
        "dataset": str(args.output / "dataset.jsonl"),
        "compiled_directory": str(args.output / "compiled"),
    }
    checked = load_examples({**config, **addition, "training_supplements": []}, ROOT, None)
    assert all(
        e.split == "train"
        and e.model_input not in excluded_evidence
        and structural_key(e.expected.decode()) not in excluded_keys
        for e in checked
    )
    pairs = Counter(r["contrast_pair"] for r in selected)
    report = {
        "schema": "yaradec.alias-supplement/v1",
        "seed": args.seed,
        "candidate_count": len(generated),
        "selected_count": len(selected),
        "families": dict(family_counts),
        "unique_evidence": len(kept_evidence),
        "complete_contrast_pairs": sum(v == 2 for v in pairs.values()),
        "rejections": dict(rejections),
        "compiler_image": compiler_id,
        "base_config_sha256": digest(args.base_config),
        "regression_spec_sha256": digest(args.regression_spec),
        "probe_dataset_sha256": digest(args.probe_corpus / "dataset.jsonl"),
        "dataset_sha256": digest(args.output / "dataset.jsonl"),
        "excluded_evaluation_rows": len(held_out),
        "evaluation_overlap": 0,
        "quality": quality,
        "training_authorized": True,
        "authorization": "user request to continue local scratch-model training",
        "scope": "Reusable synthetic training supplement; no deployment qualification",
    }
    (args.output / "coverage.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    main()
