"""Train a random-initialized byte model from compiled YARA to canonical source."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import sys
import time
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

import mlx.core as mx
import mlx.nn as nn
import mlx.optimizers as optim
import numpy as np
from mlx.utils import tree_flatten, tree_unflatten

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from yaradec.scratch_model import (  # noqa: E402
    BOS,
    EOS,
    PAD,
    VOCABULARY_SIZE,
    RawYaraTransformer,
    resolved_instruction_evidence,
    substitute_slots,
)
from yaradec.training.decoding_constraints import (  # noqa: E402
    SLOT_BUDGET_MODES,
    constraint_manifest,
    output_token_bias,
    validate_target_coverage,
)
from yaradec.training.input_tokens import (  # noqa: E402
    BYTE_INPUT,
    LEXEME_INPUT,
    encode_evidence,
    input_codec_manifest,
    validate_input_mode,
    validate_input_transition,
)
from yaradec.training.resources import configure_mlx_limits, exclusive_mlx_job  # noqa: E402
from yaradec.training.target_tokens import (  # noqa: E402
    BYTE_TARGET,
    LEXEME_BYTES,
    LEXEME_TARGET,
    TOKEN_CATEGORIES,
    decode_target,
    encode_target,
    target_codec_manifest,
    token_category,
    validate_target_mode,
)


@dataclass(frozen=True)
class Example:
    identifier: str
    structure: str
    split: str
    original_split: str
    model_input: bytes
    target: bytes
    expected: bytes
    slots: dict[str, str]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_config(path: Path) -> dict[str, Any]:
    config = json.loads(path.read_text())
    if config.get("schema") != "yaradec.scratch-training/v1":
        raise ValueError("unsupported training configuration")
    if config.get("provenance", {}).get("pretrained_weights") is not False:
        raise ValueError("scratch training must not declare pretrained weights")
    if config.get("provenance", {}).get("pretrained_tokenizer") is not False:
        raise ValueError("scratch training must not declare a pretrained tokenizer")
    validate_target_mode(config["training"].get("target_tokenization", BYTE_TARGET))
    input_mode = config["training"].get("input_tokenization", BYTE_INPUT)
    validate_input_mode(input_mode)
    constraint_manifest(config["training"])
    if (
        input_mode == LEXEME_INPUT
        and config["training"].get("target_tokenization") != LEXEME_TARGET
    ):
        raise ValueError("evidence lexemes require aligned lexeme targets")
    if config["training"].get("target_tokenization", BYTE_TARGET) != BYTE_TARGET:
        if not 1 <= int(config["training"].get("max_decoded_condition_bytes", 0)) <= 4096:
            raise ValueError("lexeme targets require a decoded condition limit from 1 to 4096")
    return config


def load_examples(config: dict[str, Any], root: Path, limit: int | None) -> list[Example]:
    dataset = root / str(config["dataset"])
    compiled_root = root / str(config["compiled_directory"])
    rows = [json.loads(line) for line in dataset.read_text().splitlines() if line]
    if limit is not None:
        rows = rows[:limit]
    split_strategy = str(config.get("split_strategy", "original"))
    reassigned: dict[str, str] = {}
    if split_strategy == "within-structure-70-15-15":
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in rows:
            grouped[str(row["structure"])].append(row)
        for group in grouped.values():
            ordered = sorted(group, key=lambda item: str(item["identifier"]))
            train_end = int(len(ordered) * 0.70)
            valid_end = train_end + int(len(ordered) * 0.15)
            for index, row in enumerate(ordered):
                split = "train" if index < train_end else "valid" if index < valid_end else "test"
                reassigned[str(row["identifier"])] = split
    elif split_strategy != "original":
        raise ValueError(f"unsupported split strategy: {split_strategy}")
    examples: list[Example] = []
    for row in rows:
        if row.get("recovery_status") != "complete":
            raise ValueError(f"unverified recovery record: {row.get('identifier')}")
        compiled = (compiled_root / f"{row['identifier']}.yarc").read_bytes()
        if sha256(compiled) != row["compiled_sha256"]:
            raise ValueError(f"compiled hash mismatch: {row['identifier']}")
        expected = str(row["recovered_condition"]).encode()
        model_input, target, slots = resolved_instruction_evidence(compiled, expected.decode())
        mode = config.get("training", {}).get("target_tokenization", BYTE_TARGET)
        if mode != BYTE_TARGET and not model_input.isascii():
            raise ValueError("lexeme training requires ASCII compiler evidence")
        target = encode_target(target, mode)
        model_input = encode_evidence(
            model_input, config.get("training", {}).get("input_tokenization", BYTE_INPUT)
        )
        validate_target_coverage(model_input, target, config.get("training", {}))
        if mode != BYTE_TARGET and "max_decoded_condition_bytes" in config["training"]:
            if len(expected) > int(config["training"]["max_decoded_condition_bytes"]):
                raise ValueError(f"decoded target exceeds condition limit: {row['identifier']}")
        examples.append(
            Example(
                identifier=str(row["identifier"]),
                structure=str(row["structure"]),
                split=reassigned.get(str(row["identifier"]), str(row["split"])),
                original_split=str(row["split"]),
                model_input=model_input,
                target=target,
                expected=expected,
                slots=slots,
            )
        )
    if not examples:
        raise ValueError("training dataset is empty")
    held_out = {example.expected for example in examples if example.split != "train"}
    identifiers = {example.identifier for example in examples}
    for supplement in config.get("training_supplements", []):
        supplemental_config = {
            "dataset": supplement["dataset"],
            "compiled_directory": supplement["compiled_directory"],
            "split_strategy": "original",
            "training": config.get("training", {}),
        }
        additions = load_examples(supplemental_config, root, None)
        for example in additions:
            if example.split != "train":
                raise ValueError("supplements must contain training records only")
            if example.identifier in identifiers:
                raise ValueError(f"duplicate supplemental identifier: {example.identifier}")
            if example.expected in held_out:
                raise ValueError(f"supplement repeats a held-out condition: {example.identifier}")
            identifiers.add(example.identifier)
        examples.extend(additions)
    return examples


def batches(
    examples: list[Example],
    indices: list[int],
    batch_size: int,
    max_input: int,
    max_target: int,
) -> Iterator[tuple[mx.array, mx.array, mx.array, mx.array]]:
    for start in range(0, len(indices), batch_size):
        selected = [examples[index] for index in indices[start : start + batch_size]]
        source_width = min(
            max_input,
            max(64, math.ceil((max(len(item.model_input) for item in selected) + 1) / 64) * 64),
        )
        target_width = min(
            max_target,
            max(32, math.ceil((max(len(item.target) for item in selected) + 1) / 32) * 32),
        )
        source = np.full((len(selected), source_width), PAD, dtype=np.int32)
        decoder = np.full((len(selected), target_width + 1), PAD, dtype=np.int32)
        labels = np.full((len(selected), target_width + 1), PAD, dtype=np.int32)
        source_lengths = np.zeros(len(selected), dtype=np.int32)
        target_lengths = np.zeros(len(selected), dtype=np.int32)
        for row, example in enumerate(selected):
            target = example.target
            input_length = len(example.model_input) + 1
            if input_length > max_input:
                raise ValueError(f"input exceeds configured limit: {example.identifier}")
            if len(target) + 1 > max_target:
                raise ValueError(f"target exceeds configured limit: {example.identifier}")
            source[row, : len(example.model_input)] = np.frombuffer(
                example.model_input, dtype=np.uint8
            )
            source[row, len(example.model_input)] = EOS
            decoder[row, 0] = BOS
            decoder[row, 1 : len(target) + 1] = np.frombuffer(target, dtype=np.uint8)
            labels[row, : len(target)] = np.frombuffer(target, dtype=np.uint8)
            labels[row, len(target)] = EOS
            source_lengths[row] = input_length
            target_lengths[row] = len(target) + 1
        yield (
            mx.array(source),
            mx.array(source_lengths),
            mx.array(decoder[:, :-1]),
            mx.array(labels[:, :-1]),
        )


def loss_function(
    model: RawYaraTransformer,
    source: mx.array,
    source_lengths: mx.array,
    decoder: mx.array,
    labels: mx.array,
    *,
    token_weights: mx.array | None = None,
) -> mx.array:
    target_lengths = mx.sum(labels != PAD, axis=1).astype(mx.int32)
    logits = model(source, source_lengths, decoder, target_lengths)
    valid = labels != PAD
    safe_labels = mx.where(valid, labels, mx.array(0, labels.dtype))
    losses = nn.losses.cross_entropy(logits, safe_labels)
    weights = valid.astype(losses.dtype)
    if token_weights is not None:
        weights = weights * token_weights[safe_labels]
    return mx.sum(losses * weights) / mx.maximum(mx.sum(weights), 1)


def training_token_weights(
    examples: list[Example], indices: list[int], training: dict[str, Any]
) -> tuple[mx.array | None, dict[str, object]]:
    strategy = str(training.get("token_weighting", "none"))
    multipliers = training.get("token_category_multipliers", {})
    if multipliers:
        if strategy != "inverse_sqrt" or training.get("target_tokenization") != LEXEME_TARGET:
            raise ValueError("semantic token weighting requires inverse_sqrt and lexeme targets")
        if not isinstance(multipliers, dict) or set(multipliers) - TOKEN_CATEGORIES:
            raise ValueError("unknown semantic token category")
        if any(not math.isfinite(float(v)) or not 1 <= float(v) <= 8 for v in multipliers.values()):
            raise ValueError("semantic token multipliers must be finite values from 1 to 8")
    if strategy == "none":
        return None, {"strategy": "none"}
    if strategy != "inverse_sqrt":
        raise ValueError(f"unsupported token weighting strategy: {strategy}")
    counts = np.zeros(VOCABULARY_SIZE, dtype=np.float64)
    for index in indices:
        target = np.frombuffer(examples[index].target, dtype=np.uint8)
        np.add.at(counts, target, 1)
        counts[EOS] += 1
    observed = counts > 0
    raw = np.ones(VOCABULARY_SIZE, dtype=np.float64)
    raw[observed] = np.sqrt(counts[observed].max() / counts[observed])
    for token in np.flatnonzero(observed):
        raw[token] *= float(multipliers.get(token_category(int(token)), 1))
    maximum = float(training.get("max_token_weight", 4.0))
    if maximum < 1:
        raise ValueError("maximum token weight must be at least one")
    raw = np.minimum(raw, maximum)
    occurrence_mean = float(np.sum(raw[observed] * counts[observed]) / np.sum(counts))
    raw[observed] /= occurrence_mean
    report = {
        "strategy": strategy,
        "maximum_configured": maximum,
        "minimum_observed": float(raw[observed].min()),
        "maximum_observed": float(raw[observed].max()),
        "observed_tokens": int(observed.sum()),
        "category_multipliers": multipliers,
    }
    return mx.array(raw.astype(np.float32)), report


def evaluate_loss(
    model: RawYaraTransformer,
    examples: list[Example],
    indices: list[int],
    training: dict[str, Any],
) -> float:
    model.eval()
    weighted = 0.0
    count = 0
    for batch in batches(
        examples,
        indices,
        int(training["batch_size"]),
        int(training["max_input_bytes"]),
        int(training["max_target_bytes"]),
    ):
        value = loss_function(model, *batch)
        mx.eval(value)
        size = int(batch[0].shape[0])
        weighted += float(value.item()) * size
        count += size
    return weighted / max(count, 1)


def greedy_generate(model: RawYaraTransformer, example: Example, training: dict[str, Any]) -> bytes:
    max_input = int(training["max_input_bytes"])
    input_length = len(example.model_input) + 1
    source_width = min(max_input, max(64, math.ceil(input_length / 64) * 64))
    source = np.full((1, source_width), PAD, dtype=np.int32)
    source[0, : len(example.model_input)] = np.frombuffer(example.model_input, dtype=np.uint8)
    source[0, len(example.model_input)] = EOS
    model.eval()
    memory, source_mask = model.encode(mx.array(source), mx.array([input_length], dtype=mx.int32))
    generated = [BOS]
    bias = output_token_bias(example.model_input, training)
    bias = mx.array(bias) if bias is not None else None
    for _ in range(int(training["max_target_bytes"])):
        if training.get("decoding_constraints") in SLOT_BUDGET_MODES:
            bias = mx.array(output_token_bias(example.model_input, training, prefix=generated[1:]))
        target = mx.array([generated], dtype=mx.int32)
        logits = model.decode(
            target,
            mx.array([len(generated)], dtype=mx.int32),
            memory,
            source_mask,
        )
        if bias is not None:
            logits = logits + bias
        token = int(mx.argmax(logits[0, -1]).item())
        if token == EOS:
            break
        if not 0 <= token <= 255:
            return b""
        generated.append(token)
    return bytes(generated[1:])


def render_candidate(template: bytes, slots: dict[str, str], mode: str = BYTE_TARGET) -> bytes:
    """Render a generated template, treating malformed early outputs as non-matches."""
    try:
        return substitute_slots(decode_target(template, mode), slots)
    except (UnicodeDecodeError, ValueError):
        return b""


def evaluate_generation(
    model: RawYaraTransformer,
    examples: list[Example],
    indices: list[int],
    training: dict[str, Any],
) -> dict[str, Any]:
    totals: dict[str, int] = defaultdict(int)
    exact: dict[str, int] = defaultdict(int)
    for index in indices:
        example = examples[index]
        template = greedy_generate(model, example, training)
        rendered = render_candidate(
            template, example.slots, training.get("target_tokenization", BYTE_TARGET)
        )
        totals[example.structure] += 1
        exact[example.structure] += rendered == example.expected
    return {
        "exact": sum(exact.values()),
        "total": sum(totals.values()),
        "by_structure": {
            structure: {"exact": exact[structure], "total": total}
            for structure, total in sorted(totals.items())
        },
    }


def parameter_count(model: RawYaraTransformer) -> int:
    return sum(int(value.size) for _, value in tree_flatten(model.parameters()))


def initialize_target_lexemes(model: RawYaraTransformer) -> dict[str, object]:
    """Seed previously unused ASCII-high rows from this local model's byte embeddings."""
    original = model.tokens.weight
    rows = [original[index] for index in range(VOCABULARY_SIZE)]
    for token, spelling in LEXEME_BYTES.items():
        letters = original[mx.array(list(spelling), dtype=mx.int32)]
        vector = mx.mean(letters, axis=0)
        desired_norm = mx.mean(mx.linalg.norm(letters, axis=1))
        rows[token] = vector * desired_norm / mx.maximum(mx.linalg.norm(vector), 1e-8)
    model.tokens.weight = mx.stack(rows)
    mx.eval(model.parameters())
    return {
        "mode": LEXEME_TARGET,
        "initialized_rows": len(LEXEME_BYTES),
        "source": "same local checkpoint's ASCII embeddings",
        "pretrained": False,
    }


def display_template(template: bytes, training: dict[str, Any]) -> str:
    try:
        return decode_target(template, training.get("target_tokenization", BYTE_TARGET)).decode()
    except (UnicodeError, ValueError):
        return "[invalid target tokens]"


def learning_rate_for_epoch(training: dict[str, Any], epoch: int) -> float:
    value = float(training["learning_rate"])
    for stage in training.get("learning_rate_schedule", []):
        if epoch >= int(stage["epoch"]):
            value = float(stage["learning_rate"])
    return value


def save_checkpoint(
    output: Path,
    epoch: int,
    step: int,
    model: RawYaraTransformer,
    optimizer: optim.Optimizer,
    metrics: dict[str, Any],
) -> Path:
    checkpoint = output / "checkpoints" / f"epoch-{epoch:04d}"
    checkpoint.mkdir(parents=True, exist_ok=False)
    mx.eval(model.parameters(), optimizer.state)
    model.save_weights(str(checkpoint / "model.safetensors"))
    mx.save_safetensors(
        str(checkpoint / "optimizer.safetensors"), dict(tree_flatten(optimizer.state))
    )
    state = {"epoch": epoch, "step": step, "metrics": metrics}
    (checkpoint / "state.json").write_text(json.dumps(state, indent=2) + "\n")
    (output / "latest.json").write_text(
        json.dumps({"checkpoint": str(checkpoint), **state}, indent=2) + "\n"
    )
    return checkpoint


def restore_checkpoint(
    checkpoint: Path, model: RawYaraTransformer, optimizer: optim.Optimizer
) -> tuple[int, int]:
    model.load_weights(str(checkpoint / "model.safetensors"))
    saved_optimizer = mx.load(str(checkpoint / "optimizer.safetensors"))
    optimizer.state = tree_unflatten(list(saved_optimizer.items()))
    state = json.loads((checkpoint / "state.json").read_text())
    mx.eval(model.parameters(), optimizer.state)
    return int(state["epoch"]), int(state["step"])


def restore_weights(checkpoint: Path, model: RawYaraTransformer) -> tuple[int, int]:
    """Restore model weights while deliberately resetting optimizer momentum."""
    model.load_weights(str(checkpoint / "model.safetensors"))
    state = json.loads((checkpoint / "state.json").read_text())
    mx.eval(model.parameters())
    return int(state["epoch"]), int(state["step"])


def grow_from_checkpoint(checkpoint: Path, model: RawYaraTransformer) -> dict[str, int | str]:
    """Preserve learned weights and initialize added residual blocks as identities."""
    if not all(
        layer.norm_first for group in (model.encoder, model.decoder) for layer in group.layers
    ):
        raise ValueError("identity growth requires pre-normalized residual layers")
    saved = dict(mx.load(str(checkpoint / "model.safetensors")))
    current = dict(tree_flatten(model.parameters()))
    if extras := sorted(saved.keys() - current.keys()):
        raise ValueError(
            "capacity-growth source contains parameters absent from the larger model: "
            + ", ".join(extras)
        )
    mismatched = sorted(name for name, value in saved.items() if value.shape != current[name].shape)
    if mismatched:
        raise ValueError(
            "capacity-growth source has incompatible parameter shapes: " + ", ".join(mismatched)
        )
    missing = sorted(current.keys() - saved.keys())
    if not missing:
        raise ValueError("capacity-growth target does not add any parameters")
    model.load_weights(list(saved.items()), strict=False)
    identity_initialized = [
        name
        for name in missing
        if name.endswith((".out_proj.weight", ".linear2.weight", ".linear2.bias"))
    ]
    model.update(
        tree_unflatten([(name, mx.zeros_like(current[name])) for name in identity_initialized]),
        strict=False,
    )
    state = json.loads((checkpoint / "state.json").read_text())
    mx.eval(model.parameters())
    return {
        "source_checkpoint": str(checkpoint.resolve()),
        "source_weights_sha256": sha256((checkpoint / "model.safetensors").read_bytes()),
        "source_state_sha256": sha256((checkpoint / "state.json").read_bytes()),
        "source_epoch": int(state["epoch"]),
        "source_parameters": sum(int(value.size) for value in saved.values()),
        "loaded_tensors": len(saved),
        "new_tensors": len(missing),
        "new_parameters": sum(int(current[name].size) for name in missing),
        "identity_initialized_tensors": len(identity_initialized),
    }


def write_event(stream: Any, event: dict[str, Any]) -> None:
    event = {"timestamp": time.time(), **event}
    line = json.dumps(event, sort_keys=True)
    stream.write(line + "\n")
    stream.flush()
    print(line, flush=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path("configs/scratch_raw_to_yara.json"))
    parser.add_argument("--resume", type=Path)
    parser.add_argument("--resume-weights-only", action="store_true")
    parser.add_argument("--initialize-target-lexemes", action="store_true")
    parser.add_argument("--retokenize-input", action="store_true")
    parser.add_argument("--grow-from", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--max-epochs", type=int)
    args = parser.parse_args()

    root = ROOT
    config = read_config(root / args.config if not args.config.is_absolute() else args.config)
    training = config["training"]
    output = args.output or Path(str(config["output_directory"]))
    if not output.is_absolute():
        output = root / output
    output.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    mx.random.seed(int(config["seed"]))
    random.seed(int(config["seed"]))

    examples = load_examples(config, root, args.limit)
    split_indices = {
        split: [index for index, example in enumerate(examples) if example.split == split]
        for split in ("train", "valid", "test")
    }
    if not split_indices["train"] or not split_indices["valid"]:
        raise ValueError("training and validation splits must both be nonempty")

    model = RawYaraTransformer(config["model"])
    optimizer = optim.AdamW(
        learning_rate=float(training["learning_rate"]),
        weight_decay=float(training["weight_decay"]),
    )
    optimizer.init(model.trainable_parameters())
    start_epoch = 0
    global_step = 0
    growth_report: dict[str, int | str] | None = None
    if args.resume_weights_only and not args.resume:
        parser.error("--resume-weights-only requires --resume")
    if args.grow_from and args.resume:
        parser.error("--grow-from cannot be combined with --resume")
    if args.grow_from and args.resume_weights_only:
        parser.error("--grow-from cannot be combined with --resume-weights-only")
    if args.resume:
        if args.resume_weights_only:
            start_epoch, global_step = restore_weights(args.resume, model)
        else:
            start_epoch, global_step = restore_checkpoint(args.resume, model, optimizer)
    elif args.grow_from:
        growth_report = grow_from_checkpoint(args.grow_from, model)

    target_mode = training.get("target_tokenization", BYTE_TARGET)
    target_initialization = None
    if args.initialize_target_lexemes:
        if not args.resume_weights_only or target_mode != LEXEME_TARGET:
            parser.error("lexeme initialization requires weights-only resume and lexeme targets")
        parent = json.loads((args.resume.parent.parent / "run.json").read_text())
        if parent.get("target_tokenization", BYTE_TARGET) != BYTE_TARGET:
            raise ValueError("parent checkpoint already uses lexeme targets")
        target_initialization = initialize_target_lexemes(model)
    elif args.resume:
        parent = json.loads((args.resume.parent.parent / "run.json").read_text())
        if parent.get("target_tokenization", BYTE_TARGET) != target_mode:
            raise ValueError("target format changed without explicit lexeme initialization")

    input_mode = training.get("input_tokenization", BYTE_INPUT)
    if args.grow_from:
        parent = json.loads((args.grow_from.parent.parent / "run.json").read_text())
        assert growth_report is not None
        growth_report["source_run_sha256"] = sha256(
            (args.grow_from.parent.parent / "run.json").read_bytes()
        )
        if (
            parent.get("input_tokenization", BYTE_INPUT) != input_mode
            or parent.get("target_tokenization", BYTE_TARGET) != target_mode
        ):
            raise ValueError("capacity growth requires unchanged input and target codecs")
    validate_input_transition(
        parent if args.resume or args.grow_from else None,
        input_mode,
        retokenize=args.retokenize_input,
        weights_only=args.resume_weights_only,
    )

    token_weights, token_weighting_report = training_token_weights(
        examples, split_indices["train"], training
    )

    structure_repeats = {
        str(structure): int(repeats)
        for structure, repeats in training.get("structure_repeats", {}).items()
    }
    if any(repeats < 1 for repeats in structure_repeats.values()):
        raise ValueError("structure repeat counts must be positive")
    hard_evidence_sha256 = {str(digest) for digest in training.get("hard_evidence_sha256", [])}
    if any(len(digest) != 64 for digest in hard_evidence_sha256):
        raise ValueError("hard evidence hashes must be SHA-256 hex digests")
    hard_evidence_repeat = int(training.get("hard_evidence_repeat", 1))
    if hard_evidence_repeat < 1:
        raise ValueError("hard evidence repeat count must be positive")

    epochs = int(args.max_epochs or training["epochs"])
    manifest = {
        "schema": "yaradec.scratch-training-run/v1",
        "name": config["name"],
        "config_sha256": sha256((root / args.config).read_bytes()),
        "dataset_sha256": sha256((root / str(config["dataset"])).read_bytes()),
        "training_supplements": [
            {**item, "dataset_sha256": sha256((root / item["dataset"]).read_bytes())}
            for item in config.get("training_supplements", [])
        ],
        "resume_checkpoint": None
        if args.resume is None
        else {
            "path": str(args.resume.resolve()),
            "weights_sha256": sha256((args.resume / "model.safetensors").read_bytes()),
            "state_sha256": sha256((args.resume / "state.json").read_bytes()),
            "parent_run_sha256": sha256((args.resume.parent.parent / "run.json").read_bytes()),
        },
        "initialization": "random",
        "pretrained_weights": False,
        "pretrained_tokenizer": False,
        "vocabulary": "bytes 0-255 plus PAD/BOS/EOS"
        if target_mode == BYTE_TARGET
        else "ASCII bytes plus project-defined YARA lexemes and PAD/BOS/EOS",
        "target_tokenization": target_mode,
        "input_tokenization": input_mode,
        "input_codec": input_codec_manifest(input_mode),
        "decoding_constraints": constraint_manifest(training),
        "target_codec": target_codec_manifest(target_mode),
        "target_initialization": target_initialization,
        "input_representation": config["provenance"]["input"],
        "target_representation": config["provenance"]["target"],
        "parameters": parameter_count(model),
        "splits": {key: len(value) for key, value in split_indices.items()},
        "split_strategy": config.get("split_strategy", "original"),
        "original_structure_holdout": {
            split: sorted(
                {example.structure for example in examples if example.original_split == split}
            )
            for split in ("train", "valid", "test")
        },
        "structures": {
            split: sorted({examples[index].structure for index in indices})
            for split, indices in split_indices.items()
        },
        "epochs_requested": epochs,
        "resume_weights_only": bool(args.resume_weights_only),
        "capacity_growth": growth_report,
        "structure_repeats": structure_repeats,
        "hard_evidence_sha256": sorted(hard_evidence_sha256),
        "hard_evidence_repeat": hard_evidence_repeat,
        "token_weighting": token_weighting_report,
        "command": " ".join(sys.argv),
    }
    (output / "run.json").write_text(json.dumps(manifest, indent=2) + "\n")
    with (output / "run-history.jsonl").open("a", encoding="utf-8") as history:
        history.write(json.dumps(manifest, sort_keys=True) + "\n")

    def training_loss(model: RawYaraTransformer, *batch: mx.array) -> mx.array:
        return loss_function(model, *batch, token_weights=token_weights)

    value_and_grad = nn.value_and_grad(model, training_loss)
    state = [model.state, optimizer.state, mx.random.state]

    @partial(mx.compile, inputs=state, outputs=state)
    def train_step(*batch: mx.array) -> tuple[mx.array, mx.array]:
        value, gradients = value_and_grad(model, *batch)
        gradients, norm = optim.clip_grad_norm(gradients, float(training["gradient_clip"]))
        optimizer.update(model, gradients)
        return value, norm

    log_path = output / "training.jsonl"
    with log_path.open("a", encoding="utf-8") as log:
        write_event(log, {"event": "start", **manifest, "resume_epoch": start_epoch})
        best_validation = float("inf")
        best_epoch = 0
        best_generation_exact = -1
        best_generation_epoch = 0
        began = time.monotonic()
        completed_epoch = start_epoch
        for epoch in range(start_epoch + 1, epochs + 1):
            completed_epoch = epoch
            current_learning_rate = learning_rate_for_epoch(training, epoch)
            optimizer.learning_rate = current_learning_rate
            model.train()
            order = [
                index
                for index in split_indices["train"]
                for _ in range(
                    max(
                        structure_repeats.get(examples[index].structure, 1),
                        hard_evidence_repeat
                        if sha256(examples[index].model_input) in hard_evidence_sha256
                        else 1,
                    )
                )
            ]
            random.Random(int(config["seed"]) + epoch).shuffle(order)
            total = 0.0
            seen = 0
            peak_norm = 0.0
            epoch_start = time.monotonic()
            for batch in batches(
                examples,
                order,
                int(training["batch_size"]),
                int(training["max_input_bytes"]),
                int(training["max_target_bytes"]),
            ):
                value, norm = train_step(*batch)
                mx.eval(value, norm, model.parameters(), optimizer.state)
                size = int(batch[0].shape[0])
                total += float(value.item()) * size
                peak_norm = max(peak_norm, float(norm.item()))
                seen += size
                global_step += 1
                if global_step % 250 == 0:
                    write_event(
                        log,
                        {
                            "event": "progress",
                            "epoch": epoch,
                            "step": global_step,
                            "examples_seen": seen,
                            "examples_scheduled": len(order),
                            "train_loss_so_far": total / seen,
                            "epoch_elapsed_seconds": time.monotonic() - epoch_start,
                        },
                    )

            validation = evaluate_loss(model, examples, split_indices["valid"], training)
            metrics: dict[str, Any] = {
                "event": "epoch",
                "epoch": epoch,
                "step": global_step,
                "train_loss": total / seen,
                "validation_loss": validation,
                "validation_perplexity": math.exp(min(validation, 20)),
                "gradient_norm_peak": peak_norm,
                "learning_rate": current_learning_rate,
                "epoch_seconds": time.monotonic() - epoch_start,
                "elapsed_seconds": time.monotonic() - began,
                "mlx_peak_memory_bytes": int(mx.get_peak_memory()),
            }
            if validation < best_validation:
                best_validation = validation
                best_epoch = epoch
                model.save_weights(str(output / "best.safetensors"))
                metrics["best"] = True

            if epoch % int(training["sample_every_epochs"]) == 0:
                per_split = int(training["sample_count_per_split"])
                sample_rows = (
                    split_indices["train"][:per_split] + split_indices["valid"][:per_split]
                )
                generated = [
                    greedy_generate(model, examples[index], training) for index in sample_rows
                ]
                rendered = [
                    render_candidate(candidate, examples[index].slots, target_mode)
                    for candidate, index in zip(generated, sample_rows, strict=True)
                ]
                metrics["sample_exact"] = sum(
                    candidate == examples[index].expected
                    for candidate, index in zip(rendered, sample_rows, strict=True)
                )
                metrics["sample_total"] = len(sample_rows)
                metrics["samples"] = [
                    {
                        "identifier": examples[index].identifier,
                        "split": examples[index].split,
                        "generated_template": display_template(candidate, training),
                        "generated": output.decode(errors="replace"),
                        "target_template": display_template(examples[index].target, training),
                        "target": examples[index].expected.decode(errors="replace"),
                    }
                    for candidate, output, index in zip(
                        generated, rendered, sample_rows, strict=True
                    )
                ]

            if epoch % int(training["generation_eval_every_epochs"]) == 0:
                generation = evaluate_generation(model, examples, split_indices["valid"], training)
                metrics["generation_validation"] = generation
                if int(generation["exact"]) == int(generation["total"]):
                    metrics["generation_test"] = evaluate_generation(
                        model, examples, split_indices["test"], training
                    )
                if int(generation["exact"]) > best_generation_exact:
                    best_generation_exact = int(generation["exact"])
                    best_generation_epoch = epoch
                    model.save_weights(str(output / "best-exact.safetensors"))
                    metrics["best_generation"] = True

            write_event(log, metrics)
            checkpoint: Path | None = None
            if epoch % int(training["checkpoint_every_epochs"]) == 0 or epoch == epochs:
                checkpoint = save_checkpoint(output, epoch, global_step, model, optimizer, metrics)
                write_event(
                    log,
                    {"event": "checkpoint", "epoch": epoch, "path": str(checkpoint)},
                )
            last_improvement = max(best_epoch, best_generation_epoch)
            if epoch - last_improvement >= int(training["early_stopping_patience"]):
                if checkpoint is None:
                    checkpoint = save_checkpoint(
                        output, epoch, global_step, model, optimizer, metrics
                    )
                write_event(
                    log,
                    {
                        "event": "early_stop",
                        "epoch": epoch,
                        "best_epoch": best_epoch,
                        "best_validation_loss": best_validation,
                        "best_generation_epoch": best_generation_epoch,
                        "best_generation_exact": best_generation_exact,
                        "path": str(checkpoint),
                    },
                )
                break
            generation = metrics.get("generation_validation")
            if (
                training.get("stop_when_generation_exact") is True
                and isinstance(generation, dict)
                and generation.get("exact") == generation.get("total")
            ):
                if checkpoint is None:
                    checkpoint = save_checkpoint(
                        output, epoch, global_step, model, optimizer, metrics
                    )
                write_event(
                    log,
                    {
                        "event": "target_reached",
                        "epoch": epoch,
                        "generation_validation": generation,
                        "generation_test": metrics["generation_test"],
                        "path": str(checkpoint),
                    },
                )
                break

        final_validation = evaluate_loss(model, examples, split_indices["valid"], training)
        final_test = (
            evaluate_loss(model, examples, split_indices["test"], training)
            if split_indices["test"]
            else None
        )
        write_event(
            log,
            {
                "event": "complete",
                "epochs": completed_epoch,
                "steps": global_step,
                "validation_loss": final_validation,
                "test_loss": final_test,
                "elapsed_seconds": time.monotonic() - began,
            },
        )
    return 0


if __name__ == "__main__":
    with exclusive_mlx_job(ROOT):
        configure_mlx_limits(mx)
        raise SystemExit(main())
