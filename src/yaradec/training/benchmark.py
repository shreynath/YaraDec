"""Held-out deterministic and local-Ollama benchmark harness."""

from __future__ import annotations

import json
import time
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from yaradec.binary.format import CODE
from yaradec.disassembler.decoder import Instruction
from yaradec.pipeline import Recovery, recover_bytes
from yaradec.reconstruction.model_adapter import (
    ModelError,
    compile_and_compare_code,
    ollama_model_info,
    propose_condition,
)
from yaradec.reconstruction.source import render_expression, render_rules_with_condition_text
from yaradec.verification.compare import compare_compiled, corpus_for


def run_deterministic_split(root: Path, *, split: str = "test") -> dict[str, object]:
    records = [record for record in _read_jsonl(root / "dataset.jsonl") if record["split"] == split]
    output: list[dict[str, object]] = []
    for source_record in records:
        identifier = str(source_record["identifier"])
        compiled_path = root / "compiled" / f"{identifier}.yarc"
        recovery = recover_bytes(compiled_path.read_bytes())
        result = _deterministic_record(source_record, recovery, compiled_path)
        result["difficulty"] = source_record.get("difficulty")
        output.append(result)
    path = root / f"deterministic-{split}-records.jsonl"
    with path.open("w", encoding="utf-8") as stream:
        for record in output:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
    report = {
        "dataset": str(root),
        "split": split,
        "examples": len(output),
        "system": _aggregate(output)["A_deterministic"],
        "by_structure": _group_metrics(output, "structure"),
        "by_difficulty": _group_metrics(output, "difficulty"),
        "records": str(path),
        "formal_equivalence": False,
        "training_performed": False,
    }
    (root / f"deterministic-{split}-report.json").write_text(
        json.dumps(report, indent=2) + "\n"
    )
    return report


def run_benchmark(
    root: Path,
    *,
    model: str,
    limit: int,
) -> dict[str, object]:
    records = _read_jsonl(root / "dataset.jsonl")
    held_out = [record for record in records if record.get("split") == "test"]
    selected = _balanced(held_out, limit)
    model_info = ollama_model_info(model)
    output_records: list[dict[str, object]] = []
    for source_record in selected:
        identifier = str(source_record["identifier"])
        compiled_path = root / "compiled" / f"{identifier}.yarc"
        recovery = recover_bytes(compiled_path.read_bytes())
        output_records.append(_deterministic_record(source_record, recovery, compiled_path))
        for mode, system in (
            ("instructions", "B_instructions_ollama"),
            ("ir", "C_ir_ollama"),
            ("hybrid", "D_hybrid_constrained"),
        ):
            output_records.append(
                _model_record(
                    source_record,
                    recovery,
                    compiled_path,
                    model=model,
                    model_info=model_info,
                    mode=mode,
                    system=system,
                )
            )
    records_path = root / "benchmark-records.jsonl"
    with records_path.open("w", encoding="utf-8") as stream:
        for record in output_records:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
    report = {
        "dataset": str(root),
        "split": "test",
        "selected_examples": len(selected),
        "selection": "round-robin by held-out structure",
        "model": model_info,
        "inference": {
            "endpoint": "http://127.0.0.1:11434",
            "temperature": 0,
            "structured_output": True,
            "training_performed": False,
        },
        "systems": _aggregate(output_records),
        "records": str(records_path),
        "formal_equivalence": False,
    }
    (root / "benchmark.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def _deterministic_record(
    source_record: dict[str, Any],
    recovery: Recovery,
    compiled_path: Path,
) -> dict[str, object]:
    started = time.perf_counter_ns()
    source = recovery.source()
    compiled, identical, error = compile_and_compare_code(
        source,
        recovery.arena.section(CODE).data,
    )
    agreement = compare_compiled(compiled_path, source, _samples(source_record, recovery))
    accepted = compiled and identical and agreement.rate == 1.0
    return {
        "system": "A_deterministic",
        "identifier": source_record["identifier"],
        "structure": source_record["structure"],
        "proposal": source_record.get("recovered_condition"),
        "candidate_compiled": compiled,
        "condition_code_identical": identical,
        "behavioral_agreement": agreement.rate,
        "accepted": accepted,
        "rejection_reason": None if accepted else error or "validation_failed",
        "runtime_ns": time.perf_counter_ns() - started,
        "prompt_eval_count": 0,
        "eval_count": 0,
        "model_total_duration_ns": 0,
    }


def _model_record(
    source_record: dict[str, Any],
    recovery: Recovery,
    compiled_path: Path,
    *,
    model: str,
    model_info: dict[str, object],
    mode: str,
    system: str,
) -> dict[str, object]:
    started = time.perf_counter_ns()
    outcome = recovery.outcomes[0]
    if outcome.condition is None:
        raise ValueError("benchmark requires deterministic IR")
    deterministic = render_expression(outcome.condition, boolean=True)
    base: dict[str, object] = {
        "system": system,
        "identifier": source_record["identifier"],
        "structure": source_record["structure"],
        "model": model,
        "model_digest": model_info.get("digest"),
        "mode": mode,
    }
    try:
        proposal = propose_condition(
            model=model,
            rule_name=outcome.rule.identifier,
            mode=mode,
            symbols=[item.identifier for item in outcome.rule.strings],
            instructions=[_instruction_evidence(item) for item in recovery.instructions],
            ir=outcome.condition.to_dict(),
            deterministic=deterministic,
        )
        candidate_source = render_rules_with_condition_text(
            recovery.conditions.imports,
            [(outcome.rule, proposal.condition)],
        )
        compiled, identical, error = compile_and_compare_code(
            candidate_source,
            recovery.arena.section(CODE).data,
        )
        agreement = (
            compare_compiled(
                compiled_path,
                candidate_source,
                _samples(source_record, recovery),
            )
            if compiled
            else None
        )
        rate = 0.0 if agreement is None else agreement.rate
        accepted = compiled and identical and rate == 1.0
        reason = None
        if not accepted:
            if error:
                reason = f"compile_error:{error}"
            elif rate != 1.0:
                reason = "behavioral_disagreement"
            else:
                reason = "condition_code_mismatch"
        base.update(
            {
                "proposal": proposal.condition,
                "proposal_reason": proposal.reason,
                "candidate_compiled": compiled,
                "condition_code_identical": identical,
                "behavioral_agreement": rate,
                "accepted": accepted,
                "rejection_reason": reason,
                "prompt_eval_count": proposal.prompt_eval_count,
                "eval_count": proposal.eval_count,
                "model_total_duration_ns": proposal.total_duration_ns,
            }
        )
    except (ModelError, ValueError) as exc:
        base.update(
            {
                "proposal": None,
                "candidate_compiled": False,
                "condition_code_identical": False,
                "behavioral_agreement": 0.0,
                "accepted": False,
                "rejection_reason": f"model_error:{exc}",
                "prompt_eval_count": 0,
                "eval_count": 0,
                "model_total_duration_ns": 0,
            }
        )
    base["runtime_ns"] = time.perf_counter_ns() - started
    return base


def _aggregate(records: list[dict[str, object]]) -> dict[str, object]:
    systems: dict[str, list[dict[str, object]]] = defaultdict(list)
    for record in records:
        systems[str(record["system"])].append(record)
    result: dict[str, object] = {}
    for name, items in sorted(systems.items()):
        count = len(items)
        errors = Counter(
            str(item["rejection_reason"])
            for item in items
            if item.get("rejection_reason") is not None
        )
        result[name] = {
            "examples": count,
            "compilation_success": _rate(items, "candidate_compiled"),
            "condition_code_identity": _rate(items, "condition_code_identical"),
            "full_behavioral_agreement": sum(
                item.get("behavioral_agreement") == 1.0 for item in items
            )
            / count,
            "accepted": _rate(items, "accepted"),
            "mean_runtime_ns": sum(_as_int(item["runtime_ns"]) for item in items) / count,
            "prompt_eval_count": sum(_as_int(item["prompt_eval_count"]) for item in items),
            "eval_count": sum(_as_int(item["eval_count"]) for item in items),
            "model_total_duration_ns": sum(
                _as_int(item["model_total_duration_ns"]) for item in items
            ),
            "rejection_reasons": dict(sorted(errors.items())),
        }
    return result


def _rate(items: list[dict[str, object]], field: str) -> float:
    return sum(item.get(field) is True for item in items) / len(items)


def _group_metrics(
    records: list[dict[str, object]],
    field: str,
) -> dict[str, dict[str, object]]:
    grouped: dict[str, list[dict[str, object]]] = defaultdict(list)
    for record in records:
        grouped[str(record.get(field))].append(record)
    return {
        name: {
            "examples": len(items),
            "compilation_success": _rate(items, "candidate_compiled"),
            "condition_code_identity": _rate(items, "condition_code_identical"),
            "behavioral_agreement": sum(
                item.get("behavioral_agreement") == 1.0 for item in items
            )
            / len(items),
        }
        for name, items in sorted(grouped.items())
    }


def _as_int(value: object) -> int:
    return value if isinstance(value, int) else 0


def _balanced(records: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    groups: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    for record in records:
        groups[str(record["structure"])].append(record)
    selected: list[dict[str, Any]] = []
    names = sorted(groups)
    while len(selected) < min(limit, len(records)):
        progressed = False
        for name in names:
            if groups[name] and len(selected) < limit:
                selected.append(groups[name].popleft())
                progressed = True
        if not progressed:
            break
    return selected


def _samples(source_record: dict[str, Any], recovery: Recovery) -> list[bytes]:
    samples: list[bytes] = []
    for outcome in recovery.outcomes:
        samples.extend(corpus_for(outcome.rule.strings, outcome.condition))
    for encoded in source_record.get("targeted_samples_hex", []):
        samples.append(bytes.fromhex(encoded))
    return list(dict.fromkeys(samples))


def _instruction_evidence(item: Instruction) -> dict[str, object]:
    evidence: dict[str, object] = {
        "offset": item.offset,
        "name": item.name,
    }
    reference = item.reference
    if reference is not None:
        evidence["reference"] = [reference.buffer_id, reference.offset]
    if item.immediate is not None:
        evidence["immediate"] = item.immediate
    if item.jump_target is not None:
        evidence["jump_target"] = item.jump_target
    if item.rule_index is not None:
        evidence["rule_index"] = item.rule_index
    return evidence


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]
