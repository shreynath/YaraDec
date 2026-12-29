"""Measure teacher-forced token errors; these are not recovery qualification results."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

import mlx.core as mx  # noqa: E402
import numpy as np  # noqa: E402
from scripts.train_scratch_raw_to_yara import batches, load_examples, read_config  # noqa: E402

from yaradec.scratch_model import EOS, PAD, RawYaraTransformer  # noqa: E402
from yaradec.training.resources import configure_mlx_limits, exclusive_mlx_job  # noqa: E402
from yaradec.training.target_tokens import LEXEME_BYTES, LEXEME_TARGET, token_category  # noqa: E402


def spelling(token: int) -> str:
    if token == EOS:
        return "<EOS>"
    return LEXEME_BYTES[token].decode() if token in LEXEME_BYTES else repr(chr(token))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    config = read_config(args.config)
    assert config["training"]["target_tokenization"] == LEXEME_TARGET
    examples = load_examples(config, ROOT, None)
    groups = defaultdict(list)
    for i, example in enumerate(examples):
        if example.split in {"train", "valid"}:
            groups[(example.split, example.structure)].append(i)
    selected = []
    for key, values in sorted(groups.items()):
        random.Random(91201).shuffle(values)
        selected.extend(values[:16] if key[0] == "train" else values)
    model = RawYaraTransformer(config["model"])
    weights = args.checkpoint / "model.safetensors"
    model.load_weights(str(weights))
    model.eval()
    totals, correct, confusions = Counter(), Counter(), Counter()
    per_structure = defaultdict(Counter)
    for offset in range(0, len(selected), 3):
        indices = selected[offset : offset + 3]
        source, lengths, decoder, labels = next(batches(examples, indices, 3, 2048, 64))
        logits = model(source, lengths, decoder, mx.sum(labels != PAD, axis=1).astype(mx.int32))
        predicted = np.asarray(mx.argmax(logits, axis=-1))
        expected = np.asarray(labels)
        for row, index in enumerate(indices):
            example = examples[index]
            for target, actual in zip(expected[row], predicted[row], strict=True):
                if target == PAD:
                    continue
                key = (example.split, token_category(int(target)))
                totals[key] += 1
                correct[key] += int(actual == target)
                per_structure[(example.split, example.structure)]["tokens"] += 1
                per_structure[(example.split, example.structure)]["errors"] += int(actual != target)
                if actual != target:
                    confusions[(example.split, spelling(int(target)), spelling(int(actual)))] += 1
    with weights.open("rb") as stream:
        weights_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    report = {
        "schema": "yaradec.teacher-forced-token-diagnostic/v1",
        "teacher_forced": True,
        "deployment_qualification": False,
        "checkpoint": str(args.checkpoint),
        "weights_sha256": weights_digest,
        "sampling": "16 training rows per structure, seed 91201; all validation rows; no test rows",
        "examples": len(selected),
        "categories": [
            {"split": key[0], "category": key[1], "total": total, "correct": correct[key]}
            for key, total in sorted(totals.items())
        ],
        "structures": [
            {"split": key[0], "structure": key[1], **counts}
            for key, counts in sorted(per_structure.items())
        ],
        "confusions": [
            {"split": key[0], "expected": key[1], "predicted": key[2], "count": count}
            for key, count in confusions.most_common()
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"examples": len(selected), "categories": report["categories"]}))


if __name__ == "__main__":
    with exclusive_mlx_job(ROOT):
        configure_mlx_limits(mx)
        main()
