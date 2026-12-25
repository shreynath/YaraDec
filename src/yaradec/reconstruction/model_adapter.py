"""Constrained, local-only Ollama proposals for recovered conditions.

The model never receives raw compiled bytes and never replaces the
deterministic result directly. Its candidate is recompiled and the resulting
condition bytecode is compared with the original before any success status is
reported.
"""

from __future__ import annotations

import json
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from yaradec.binary.format import CODE
from yaradec.binary.parser import parse_compiled_file
from yaradec.errors import UnsupportedConstruct, YaraDecError
from yaradec.pipeline import Recovery
from yaradec.reconstruction.source import (
    render_expression,
    render_rules_with_condition_text,
)

_LOCAL_ENDPOINT = "http://127.0.0.1:11434/api/generate"
_MAX_RESPONSE_BYTES = 1_000_000
_MAX_CONDITION_CHARS = 20_000
_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {
        "condition": {"type": "string"},
        "reason": {"type": "string"},
    },
    "required": ["condition", "reason"],
    "additionalProperties": False,
}


class ModelError(YaraDecError):
    """The local model request or structured response failed."""


@dataclass
class RuleProposal:
    identifier: str
    deterministic_condition: str
    proposed_condition: str
    reason: str

    @property
    def changed(self) -> bool:
        return self.deterministic_condition != self.proposed_condition

    def to_dict(self) -> dict[str, object]:
        return {
            "identifier": self.identifier,
            "deterministic_condition": self.deterministic_condition,
            "proposed_condition": self.proposed_condition,
            "reason": self.reason,
            "changed": self.changed,
        }


@dataclass
class ModelExperiment:
    model: str
    proposals: list[RuleProposal]
    candidate_source: str
    candidate_compiled: bool
    code_identical: bool
    compile_error: str | None = None
    prompt_eval_count: int = 0
    eval_count: int = 0
    total_duration_ns: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def accepted(self) -> bool:
        return self.candidate_compiled and self.code_identical

    def to_dict(self) -> dict[str, object]:
        return {
            "model": self.model,
            "proposals": [item.to_dict() for item in self.proposals],
            "candidate_compiled": self.candidate_compiled,
            "condition_code_identical": self.code_identical,
            "accepted": self.accepted,
            "compile_error": self.compile_error,
            "prompt_eval_count": self.prompt_eval_count,
            "eval_count": self.eval_count,
            "total_duration_ns": self.total_duration_ns,
            "formal_equivalence": False,
            "notes": self.notes,
        }


@dataclass
class _Response:
    condition: str
    reason: str
    prompt_eval_count: int
    eval_count: int
    total_duration_ns: int


@dataclass
class ConditionProposal:
    condition: str
    reason: str
    prompt_eval_count: int
    eval_count: int
    total_duration_ns: int


def run_model_experiment(recovery: Recovery, *, model: str) -> ModelExperiment:
    """Ask a local model for readable conditions and verify compiled code identity."""
    if not recovery.complete:
        raise UnsupportedConstruct("model experiments require a complete deterministic recovery")
    if not model.strip():
        raise ModelError("model name is empty")

    proposals: list[RuleProposal] = []
    counts = {"prompt": 0, "eval": 0, "duration": 0}
    rule_text: list[tuple[Any, str]] = []
    for outcome in recovery.outcomes:
        if outcome.condition is None:
            raise UnsupportedConstruct(f"{outcome.rule.identifier} has no recovered condition")
        deterministic = render_expression(outcome.condition, boolean=True)
        response = _generate(
            model,
            rule_name=outcome.rule.identifier,
            expression=outcome.condition.to_dict(),
            deterministic=deterministic,
        )
        proposal = _validate_condition(response.condition)
        proposals.append(
            RuleProposal(
                identifier=outcome.rule.identifier,
                deterministic_condition=deterministic,
                proposed_condition=proposal,
                reason=response.reason,
            )
        )
        rule_text.append((outcome.rule, proposal))
        counts["prompt"] += response.prompt_eval_count
        counts["eval"] += response.eval_count
        counts["duration"] += response.total_duration_ns

    source = render_rules_with_condition_text(recovery.conditions.imports, rule_text)
    compiled, identical, error = compile_and_compare_code(
        source,
        recovery.arena.section(CODE).data,
    )
    notes = [
        "The proposal was generated only by the local Ollama endpoint.",
        "Acceptance requires compilation and byte-identical condition code.",
        "Bytecode identity is strong evidence for this pinned representation, not formal proof.",
    ]
    return ModelExperiment(
        model=model,
        proposals=proposals,
        candidate_source=source,
        candidate_compiled=compiled,
        code_identical=identical,
        compile_error=error,
        prompt_eval_count=counts["prompt"],
        eval_count=counts["eval"],
        total_duration_ns=counts["duration"],
        notes=notes,
    )


def propose_condition(
    *,
    model: str,
    rule_name: str,
    mode: str,
    symbols: list[str],
    instructions: list[dict[str, object]],
    ir: dict[str, object],
    deterministic: str,
) -> ConditionProposal:
    if mode not in {"instructions", "ir", "hybrid"}:
        raise ModelError(f"unknown proposal mode {mode!r}")
    evidence = [f"Rule: {rule_name}", f"Available string symbols: {symbols}"]
    if mode == "instructions":
        evidence.append(
            "Decoded instructions: "
            + json.dumps(instructions, sort_keys=True, separators=(",", ":"))
        )
    else:
        evidence.append(
            "Structured IR: " + json.dumps(ir, sort_keys=True, separators=(",", ":"))
        )
    if mode == "hybrid":
        evidence.append(f"Deterministic condition: {deterministic}")
    prompt = (
        "Recover exactly one semantically equivalent YARA 4.5 condition from the evidence. "
        "Preserve #, @, !, $, every identifier, numeric constant, comparison, boolean operator, "
        "and iteration construct exactly. Never invent a string, module, function, or rule. "
        "Return a single-line condition.\n\n"
        + "\n".join(evidence)
        + f"\nRequired response schema: {json.dumps(_SCHEMA, sort_keys=True)}"
    )
    response = _request(model, prompt)
    return ConditionProposal(
        condition=_validate_condition(response.condition),
        reason=response.reason,
        prompt_eval_count=response.prompt_eval_count,
        eval_count=response.eval_count,
        total_duration_ns=response.total_duration_ns,
    )


def ollama_model_info(model: str) -> dict[str, object]:
    request = urllib.request.Request("http://127.0.0.1:11434/api/tags", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ModelError(f"local Ollama model discovery failed: {exc}") from exc
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise ModelError("local Ollama model list exceeded the size limit")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ModelError("local Ollama model list is invalid JSON") from exc
    for item in payload.get("models", []):
        if isinstance(item, dict) and item.get("name") == model:
            return {
                "name": item.get("name"),
                "digest": item.get("digest"),
                "size": item.get("size"),
                "details": item.get("details"),
            }
    raise ModelError(f"local Ollama model {model!r} is not installed")


def _generate(
    model: str,
    *,
    rule_name: str,
    expression: dict[str, object],
    deterministic: str,
) -> _Response:
    prompt = (
        "You are proposing a readable YARA 4.5 condition for a decompiler experiment. "
        "Preserve every recovered identifier, constant, operator, and semantic constraint. "
        "Do not add strings, modules, functions, or rules. Return a single-line condition. "
        "If no strictly clearer equivalent exists, return the deterministic condition "
        "unchanged.\n\n"
        f"Rule: {rule_name}\n"
        f"Deterministic condition: {deterministic}\n"
        f"Recovered IR: {json.dumps(expression, sort_keys=True)}\n"
        f"Required response schema: {json.dumps(_SCHEMA, sort_keys=True)}"
    )
    return _request(model, prompt)


def _request(model: str, prompt: str) -> _Response:
    body = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "system": (
                "Output only the requested JSON object. Do not infer missing data. "
                "Semantic preservation is more important than stylistic change."
            ),
            "stream": False,
            "think": False,
            "format": _SCHEMA,
            "options": {"temperature": 0, "num_predict": 256},
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        _LOCAL_ENDPOINT,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ModelError(f"local Ollama request failed: {exc}") from exc
    if len(raw) > _MAX_RESPONSE_BYTES:
        raise ModelError("local Ollama response exceeded the size limit")
    try:
        envelope = json.loads(raw.decode("utf-8"))
        content = json.loads(envelope["response"])
        condition = content["condition"]
        reason = content["reason"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ModelError("local Ollama returned an invalid structured response") from exc
    if not isinstance(condition, str) or not isinstance(reason, str):
        raise ModelError("local Ollama response fields have invalid types")
    return _Response(
        condition=condition,
        reason=reason,
        prompt_eval_count=_nonnegative_int(envelope.get("prompt_eval_count")),
        eval_count=_nonnegative_int(envelope.get("eval_count")),
        total_duration_ns=_nonnegative_int(envelope.get("total_duration")),
    )


def _validate_condition(condition: str) -> str:
    proposal = condition.strip()
    if not proposal:
        raise ModelError("local model proposed an empty condition")
    if len(proposal) > _MAX_CONDITION_CHARS:
        raise ModelError("local model condition exceeded the size limit")
    if any(char in proposal for char in "\r\n{}"):
        raise ModelError("local model condition must be one line without braces")
    return proposal


def compile_and_compare_code(
    source: str,
    original_code: bytes,
) -> tuple[bool, bool, str | None]:
    try:
        import yara  # type: ignore[import-not-found]
    except ImportError:
        return False, False, "yara-python is not installed"
    try:
        rules = yara.compile(source=source)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "candidate.yarc"
            rules.save(str(output))
            candidate = parse_compiled_file(output.read_bytes())
    except (yara.Error, OSError, YaraDecError) as exc:
        return False, False, str(exc)
    return True, candidate.section(CODE).data == original_code, None


def _nonnegative_int(value: object) -> int:
    return value if isinstance(value, int) and value >= 0 else 0
