"""Bounded offline inference for the random-initialized condition model."""

from __future__ import annotations

import hashlib
import json
import math
import re
from copy import copy
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import mlx.core as mx
import mlx.nn as nn
import numpy as np

from yaradec.binary.format import CODE, RE_CODE, SIZE_STRING, STRINGS, SZ_POOL
from yaradec.binary.parser import parse_compiled_file, read_c_string, read_sized_string
from yaradec.binary.structures import decode_ruleset
from yaradec.disassembler.decoder import disassemble
from yaradec.errors import YaraDecError
from yaradec.limits import MAX_PATTERN_BYTES
from yaradec.pipeline import recover_bytes
from yaradec.reconstruction.model_adapter import compile_and_compare_code
from yaradec.reconstruction.source import render_rules_with_condition_text
from yaradec.training.decoding_constraints import (
    INPUT_EVIDENCE_FALLBACK,
    INPUT_ORDERED_COUNTS,
    SLOT_BUDGET_MODES,
    constraint_manifest,
    output_token_bias,
)
from yaradec.training.input_tokens import BYTE_INPUT, encode_evidence, input_codec_manifest
from yaradec.training.target_tokens import BYTE_TARGET, decode_target, target_codec_manifest

PAD = 256
BOS = 257
EOS = 258
VOCABULARY_SIZE = 259
MAX_BEAM_WIDTH = 8


class ScratchModelError(YaraDecError):
    """The scratch bundle or its bounded inference result is invalid."""


class RawYaraTransformer(nn.Module):
    """Small byte-level encoder-decoder with no pretrained components."""

    def __init__(self, config: dict[str, Any]) -> None:
        super().__init__()
        dims = int(config["dimensions"])
        heads = int(config["heads"])
        self.kernel = int(config["convolution_kernel"])
        self.stride = int(config["convolution_stride"])
        self.padding = int(config["convolution_padding"])
        self.scale = math.sqrt(dims)
        self.tokens = nn.Embedding(VOCABULARY_SIZE, dims)
        self.downsample = nn.Conv1d(
            dims,
            dims,
            self.kernel,
            stride=self.stride,
            padding=self.padding,
        )
        self.positions = nn.SinusoidalPositionalEncoding(dims)
        self.encoder = nn.TransformerEncoder(
            int(config["encoder_layers"]),
            dims,
            heads,
            int(config["mlp_dimensions"]),
            dropout=float(config["dropout"]),
            checkpoint=True,
        )
        self.decoder = nn.TransformerDecoder(
            int(config["decoder_layers"]),
            dims,
            heads,
            int(config["mlp_dimensions"]),
            dropout=float(config["dropout"]),
            checkpoint=True,
        )

    def _positioned(self, values: mx.array) -> mx.array:
        positions = self.positions(mx.arange(values.shape[1]))
        return values * self.scale + positions

    def _encoded_lengths(self, lengths: mx.array) -> mx.array:
        numerator = lengths + 2 * self.padding - (self.kernel - 1) - 1
        return numerator // self.stride + 1

    @staticmethod
    def _key_mask(lengths: mx.array, width: int) -> mx.array:
        valid = mx.arange(width)[None, :] < lengths[:, None]
        zero = mx.array(0.0, mx.float32)
        blocked = mx.array(-1e9, mx.float32)
        return mx.where(valid[:, None, None, :], zero, blocked)

    def encode(self, source: mx.array, source_lengths: mx.array) -> tuple[mx.array, mx.array]:
        values = self.downsample(self.tokens(source))
        encoded_lengths = self._encoded_lengths(source_lengths)
        source_mask = self._key_mask(encoded_lengths, values.shape[1])
        memory = self.encoder(self._positioned(values), source_mask)
        return memory, source_mask

    def decode(
        self,
        target: mx.array,
        target_lengths: mx.array,
        memory: mx.array,
        source_mask: mx.array,
    ) -> mx.array:
        target_mask = self._key_mask(target_lengths, target.shape[1])
        causal = nn.MultiHeadAttention.create_additive_causal_mask(target.shape[1])
        decoded = self.decoder(
            self._positioned(self.tokens(target)),
            memory,
            target_mask + causal[None, None, :, :],
            source_mask,
        )
        return self.tokens.as_linear(decoded)

    def __call__(
        self,
        source: mx.array,
        source_lengths: mx.array,
        target: mx.array,
        target_lengths: mx.array,
    ) -> mx.array:
        memory, source_mask = self.encode(source, source_lengths)
        return self.decode(target, target_lengths, memory, source_mask)


def _slot(prefix: str, values: dict[str, str], value: str) -> str:
    index = sum(key.startswith(f"<{prefix}") for key in values)
    token = f"<{prefix}{index}>"
    values[token] = value
    return token


def normalize_condition(
    condition: str,
    slots: dict[str, str],
    number_slots: dict[int, str],
) -> str:
    normalized = condition
    for token, value in slots.items():
        if token.startswith("<S"):
            normalized = re.sub(
                rf"(?P<sigil>[\$#@!]){re.escape(value)}\b",
                rf"\g<sigil>{token}",
                normalized,
            )
        elif token.startswith(("<R", "<T")):
            normalized = normalized.replace(value, token)

    def number(match: re.Match[str]) -> str:
        value = int(match.group(0))
        if value < 0 and value not in number_slots and -value in number_slots:
            return "-" + number_slots[-value]
        if value not in number_slots:
            raise ValueError(f"condition number {value} has no compiled operand slot")
        return number_slots[value]

    return re.sub(r"(?<![\w])-?\d+(?![\w])", number, normalized)


def resolved_instruction_evidence(
    compiled: bytes, condition: str | None = None
) -> tuple[bytes, bytes, dict[str, str]]:
    """Serialize compiler facts without symbolic recovery or source rendering."""
    arena = parse_compiled_file(compiled)
    ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
    slots: dict[str, str] = {}
    strings = {
        record.index: "$" + _slot("S", slots, record.identifier.removeprefix("$"))
        for record in ruleset.strings
    }
    rules = {record.index: _slot("R", slots, record.identifier) for record in ruleset.rules}
    number_slots: dict[int, str] = {}
    lines = [
        "RULES " + " ".join(f"{index}={name}" for index, name in sorted(rules.items())),
        "STRINGS " + " ".join(f"{index}={name}" for index, name in sorted(strings.items())),
        "CODE",
    ]
    for instruction in disassemble(arena):
        operands: list[str] = []
        if instruction.immediate is not None and instruction.name in {
            "OP_PUSH",
            "OP_PUSH_8",
            "OP_PUSH_16",
            "OP_PUSH_32",
        }:
            token = number_slots.get(instruction.immediate)
            if token is None:
                token = _slot("N", slots, str(instruction.immediate))
                number_slots[instruction.immediate] = token
                slot_relation = "slot_new"
            else:
                slot_relation = "slot_reuse"
            operands.append(f"value={token}")
            operands.append(slot_relation)
            if instruction.immediate == 1:
                operands.append("literal_one")
        elif instruction.immediate is not None and instruction.jump_target is None:
            operands.append("control")
        if instruction.rule_index is not None:
            operands.append(
                f"rule={rules.get(instruction.rule_index, str(instruction.rule_index))}"
            )
        if instruction.jump_target is not None:
            operands.append("jump")
        if instruction.reference is not None:
            ref = instruction.reference
            if ref.buffer_id == STRINGS and ref.offset % SIZE_STRING == 0:
                index = ref.offset // SIZE_STRING
                operands.append(f"string={strings.get(index, str(index))}")
            elif ref.buffer_id == SZ_POOL:
                payload, flags = read_sized_string(arena, ref, limit=MAX_PATTERN_BYTES)
                text = json.dumps(payload.decode("utf-8"), ensure_ascii=True)
                operands.append(f"text={_slot('T', slots, text)}:flags={flags}")
            elif ref.buffer_id != RE_CODE:
                try:
                    operands.append(f"name={read_c_string(arena, ref)}")
                except ValueError:
                    operands.append(f"ref={ref.buffer_id}:{ref.offset}")
            else:
                operands.append(f"regex_ref={ref.offset}")
        suffix = " " + " ".join(operands) if operands else ""
        lines.append(f"{instruction.offset} {instruction.name}{suffix}")
    target = b""
    if condition is not None:
        target = normalize_condition(condition, slots, number_slots).encode()
    return ("\n".join(lines) + "\n").encode(), target, slots


def substitute_slots(template: bytes, slots: dict[str, str]) -> bytes:
    rendered = template.decode(errors="strict")
    for token, value in slots.items():
        rendered = rendered.replace(token, value)
    if re.search(r"<[NRST]\d+>", rendered):
        raise ValueError("generated condition contains an unresolved operand slot")
    return rendered.encode()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class ScratchProposal:
    condition: str
    candidate_source: str
    candidate_compiled: bool
    condition_code_identical: bool
    compile_error: str | None
    bundle_name: str
    parameters: int
    candidate_rank: int
    candidates_tried: int

    @property
    def accepted(self) -> bool:
        return self.candidate_compiled and self.condition_code_identical

    def to_dict(self) -> dict[str, object]:
        return {
            "condition": self.condition,
            "candidate_compiled": self.candidate_compiled,
            "condition_code_identical": self.condition_code_identical,
            "accepted": self.accepted,
            "compile_error": self.compile_error,
            "bundle_name": self.bundle_name,
            "parameters": self.parameters,
            "candidate_rank": self.candidate_rank,
            "candidates_tried": self.candidates_tried,
            "formal_equivalence": False,
        }


class ScratchConditionModel:
    """Verified bundle loader and bounded single-rule condition inference."""

    def __init__(self, bundle: Path) -> None:
        self.bundle = bundle
        manifest_path = bundle / "manifest.json"
        config_path = bundle / "config.json"
        weights_path = bundle / "model.safetensors"
        try:
            self.manifest = json.loads(manifest_path.read_text())
            self.config = json.loads(config_path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise ScratchModelError(f"invalid scratch-model bundle: {exc}") from exc
        if self.manifest.get("schema") != "yaradec.scratch-condition-model/v1":
            raise ScratchModelError("unsupported scratch-model bundle schema")
        files = self.manifest.get("files", {})
        if not isinstance(files, dict):
            raise ScratchModelError("scratch-model bundle has no file manifest")
        for name, path in (("config.json", config_path), ("model.safetensors", weights_path)):
            if not path.is_file() or files.get(name) != _sha256(path):
                raise ScratchModelError(f"scratch-model bundle hash mismatch: {name}")
        audit_path = bundle / "audit.json"
        if "audit.json" in files and (
            not audit_path.is_file() or files.get("audit.json") != _sha256(audit_path)
        ):
            raise ScratchModelError("scratch-model bundle hash mismatch: audit.json")
        for split in ("validation", "test"):
            metrics = self.manifest.get(split)
            if not isinstance(metrics, dict) or not (
                type(metrics.get("total")) is int
                and metrics["total"] > 0
                and metrics.get("exact") == metrics["total"]
                and ("audit.json" not in files or metrics.get("accepted") == metrics["total"])
            ):
                raise ScratchModelError(f"scratch-model bundle lacks exact {split} evidence")
        self.training = self.config["training"]
        constraints = constraint_manifest(self.training)
        if (
            constraints["mode"] != "none"
            and self.manifest.get("decoding_constraints") != constraints
        ):
            raise ScratchModelError("scratch-model decoding constraints mismatch")
        mode = self.training.get("target_tokenization", BYTE_TARGET)
        if mode != BYTE_TARGET and self.manifest.get("target_codec") != target_codec_manifest(mode):
            raise ScratchModelError("scratch-model target codec mismatch")
        input_mode = self.training.get("input_tokenization", BYTE_INPUT)
        if input_mode != BYTE_INPUT and self.manifest.get("input_codec") != input_codec_manifest(
            input_mode
        ):
            raise ScratchModelError("scratch-model input codec mismatch")
        self.model = RawYaraTransformer(self.config["model"])
        self.model.load_weights(str(weights_path))
        mx.eval(self.model.parameters())

    def _templates(self, evidence: bytes, beam_width: int) -> list[bytes]:
        if not 1 <= beam_width <= MAX_BEAM_WIDTH:
            raise ScratchModelError(f"beam width must be between 1 and {MAX_BEAM_WIDTH}")
        if (
            self.training.get("target_tokenization", BYTE_TARGET) != BYTE_TARGET
            and not evidence.isascii()
        ):
            raise ScratchModelError("lexeme model requires ASCII compiler evidence")
        evidence = encode_evidence(evidence, self.training.get("input_tokenization", BYTE_INPUT))
        bias = output_token_bias(evidence, self.training)
        bias = mx.array(bias) if bias is not None else None
        max_input = int(self.training["max_input_bytes"])
        input_length = len(evidence) + 1
        if input_length > max_input:
            raise ScratchModelError("scratch-model input exceeds the configured byte limit")
        source_width = min(max_input, max(64, math.ceil(input_length / 64) * 64))
        source = np.full((1, source_width), PAD, dtype=np.int32)
        source[0, : len(evidence)] = np.frombuffer(evidence, dtype=np.uint8)
        source[0, len(evidence)] = EOS
        self.model.eval()
        memory, source_mask = self.model.encode(
            mx.array(source), mx.array([input_length], dtype=mx.int32)
        )
        if beam_width == 1:
            generated = [BOS]
            for _ in range(int(self.training["max_target_bytes"])):
                if self.training.get("decoding_constraints") in SLOT_BUDGET_MODES:
                    bias = mx.array(
                        output_token_bias(evidence, self.training, prefix=generated[1:])
                    )
                target = mx.array([generated], dtype=mx.int32)
                logits = self.model.decode(
                    target,
                    mx.array([len(generated)], dtype=mx.int32),
                    memory,
                    source_mask,
                )
                if bias is not None:
                    logits = logits + bias
                token = int(mx.argmax(logits[0, -1]).item())
                if token == EOS:
                    return [bytes(generated[1:])]
                if not 0 <= token <= 255:
                    raise ScratchModelError("scratch model generated an invalid byte token")
                generated.append(token)
            raise ScratchModelError("scratch model exceeded its output byte limit")
        active: list[tuple[list[int], float]] = [([BOS], 0.0)]
        finished: list[tuple[list[int], float]] = []
        for _ in range(int(self.training["max_target_bytes"])):
            if not active:
                break
            target_length = len(active[0][0])
            target = mx.array([tokens for tokens, _ in active], dtype=mx.int32)
            count = len(active)
            if self.training.get("decoding_constraints") in SLOT_BUDGET_MODES:
                bias = mx.array(
                    [
                        output_token_bias(evidence, self.training, prefix=tokens[1:])
                        for tokens, _ in active
                    ]
                )[:, None, :]
            logits = self.model.decode(
                target,
                mx.array([target_length] * count, dtype=mx.int32),
                mx.repeat(memory, count, axis=0),
                mx.repeat(source_mask, count, axis=0),
            )
            if bias is not None:
                logits = logits + bias
            log_probs = np.asarray(mx.log(mx.softmax(logits[:, -1], axis=-1)))
            candidates: list[tuple[list[int], float]] = []
            candidate_width = min(VOCABULARY_SIZE, max(beam_width * 2, 4))
            for row, (tokens, score) in enumerate(active):
                best = np.argpartition(log_probs[row], -candidate_width)[-candidate_width:]
                for raw_token in best:
                    token = int(raw_token)
                    candidate_score = score + float(log_probs[row, token])
                    if token == EOS:
                        finished.append((tokens[1:], candidate_score))
                    elif 0 <= token <= 255:
                        candidates.append((tokens + [token], candidate_score))
            candidates.sort(key=lambda item: item[1], reverse=True)
            active = candidates[:beam_width]
            finished.sort(key=lambda item: item[1], reverse=True)
            finished = finished[:beam_width]
            # Future token log probabilities cannot improve an active score.
            # Once every retained completion outranks every active prefix,
            # further decoding cannot change the returned candidates.
            if len(finished) == beam_width and (not active or active[0][1] <= finished[-1][1]):
                break
        if not finished:
            raise ScratchModelError("scratch model exceeded its output byte limit")
        unique: list[bytes] = []
        for tokens, _ in finished:
            value = bytes(tokens)
            if value not in unique:
                unique.append(value)
        return unique

    def predict_candidates(self, compiled: bytes, *, beam_width: int = 8) -> list[str]:
        arena = parse_compiled_file(compiled)
        ruleset = decode_ruleset(arena, retain_pattern_evidence=False)
        if len(ruleset.rules) != 1:
            raise ScratchModelError("scratch condition inference currently requires one rule")
        evidence, _, slots = resolved_instruction_evidence(compiled)
        conditions: list[str] = []
        for template in self._templates(evidence, beam_width):
            try:
                mode = self.training.get("target_tokenization", BYTE_TARGET)
                decoded = decode_target(template, mode)
                rendered = substitute_slots(decoded, slots).decode().strip()
                if mode != BYTE_TARGET and len(rendered.encode()) > int(
                    self.training["max_decoded_condition_bytes"]
                ):
                    continue
            except (UnicodeDecodeError, ValueError):
                continue
            if not rendered or any(char in rendered for char in "\r\n{}"):
                continue
            if rendered not in conditions:
                conditions.append(rendered)
        if not conditions:
            raise ScratchModelError("scratch model produced no valid bounded candidates")
        return conditions

    def predict(self, compiled: bytes) -> str:
        return self.predict_candidates(compiled, beam_width=1)[0]

    def propose(self, compiled: bytes, *, beam_width: int = 8) -> ScratchProposal:
        if getattr(self, "training", {}).get("decoding_constraints") != INPUT_EVIDENCE_FALLBACK:
            return self._propose_once(compiled, beam_width=beam_width)
        try:
            primary = self._propose_once(compiled, beam_width=beam_width)
        except ScratchModelError:
            primary = None
        if primary is not None and primary.accepted:
            return primary
        alternate = copy(self)
        alternate.training = {**self.training, "decoding_constraints": INPUT_ORDERED_COUNTS}
        try:
            fallback = alternate._propose_once(compiled, beam_width=beam_width)
        except ScratchModelError:
            if primary is not None:
                return primary
            raise
        offset = primary.candidates_tried if primary is not None else 0
        return replace(
            fallback,
            candidate_rank=offset + fallback.candidate_rank,
            candidates_tried=offset + fallback.candidates_tried,
        )

    def _propose_once(self, compiled: bytes, *, beam_width: int = 8) -> ScratchProposal:
        try:
            greedy = self.predict(compiled)
        except ScratchModelError:
            greedy = None
            proposals: list[ScratchProposal] = []
            rank = 0
        else:
            first = self.verify(compiled, greedy)
            if first.accepted or beam_width == 1:
                return first
            proposals = [first]
            rank = 1
        for condition in self.predict_candidates(compiled, beam_width=beam_width):
            if condition == greedy:
                continue
            rank += 1
            proposal = self.verify(
                compiled,
                condition,
                candidate_rank=rank,
                candidates_tried=rank,
            )
            proposals.append(proposal)
            if proposal.accepted:
                return proposal
        if proposals:
            return replace(proposals[0], candidates_tried=len(proposals))
        raise ScratchModelError("scratch model produced no verifiable bounded candidates")

    def verify(
        self,
        compiled: bytes,
        condition: str,
        *,
        candidate_rank: int = 1,
        candidates_tried: int = 1,
    ) -> ScratchProposal:
        """Render and bytecode-verify a condition without invoking inference again."""
        recovery = recover_bytes(compiled)
        if len(recovery.outcomes) != 1:
            raise ScratchModelError("scratch condition inference currently requires one rule")
        outcome = recovery.outcomes[0]
        try:
            source = render_rules_with_condition_text(
                recovery.conditions.imports,
                [(outcome.rule, condition)],
            )
        except YaraDecError as exc:
            raise ScratchModelError(f"candidate source cannot be rendered: {exc}") from exc
        compiled_ok, identical, error = compile_and_compare_code(
            source,
            recovery.arena.section(CODE).data,
        )
        return ScratchProposal(
            condition=condition,
            candidate_source=source,
            candidate_compiled=compiled_ok,
            condition_code_identical=identical,
            compile_error=error,
            bundle_name=str(self.manifest["name"]),
            parameters=int(self.manifest["parameters"]),
            candidate_rank=candidate_rank,
            candidates_tried=candidates_tried,
        )
