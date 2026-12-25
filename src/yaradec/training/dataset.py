"""Enrich exact-compiler artifacts and export MLX-LM chat datasets."""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from yaradec.analysis.symbolic import ConditionRecovery
from yaradec.binary.format import CODE
from yaradec.errors import YaraDecError
from yaradec.pipeline import Recovery, recover_bytes
from yaradec.reconstruction.source import render_expression
from yaradec.verification.compare import compare_compiled, corpus_for


def enrich_dataset(
    root: Path,
    *,
    compiler_version: str,
) -> dict[str, object]:
    manifest = root / "generation.jsonl"
    compiled_dir = root / "compiled"
    output = root / "dataset.jsonl"
    mlx_dir = root / "mlx"
    mlx_dir.mkdir(parents=True, exist_ok=True)
    records = _read_jsonl(manifest)
    enriched: list[dict[str, object]] = []
    seen_binary: set[str] = set()
    duplicate_binaries = 0
    for source_record in records:
        started = time.perf_counter_ns()
        identifier = str(source_record["identifier"])
        compiled_path = compiled_dir / f"{identifier}.yarc"
        record = dict(source_record)
        record["compiler_version"] = compiler_version
        if not compiled_path.exists():
            record.update(
                {
                    "recovery_status": "compiler_missing",
                    "error": f"missing {compiled_path}",
                }
            )
            enriched.append(record)
            continue
        data = compiled_path.read_bytes()
        binary_hash = hashlib.sha256(data).hexdigest()
        record["compiled_sha256"] = binary_hash
        if binary_hash in seen_binary:
            duplicate_binaries += 1
            record["exact_duplicate"] = True
        else:
            seen_binary.add(binary_hash)
            record["exact_duplicate"] = False
        try:
            recovery = recover_bytes(data)
            _add_recovery(record, recovery)
            if recovery.complete:
                recovered_source = recovery.source()
                samples = _samples(source_record, recovery)
                agreement = compare_compiled(compiled_path, recovered_source, samples)
                record["validation"] = agreement.to_dict()
                record["recovered_source"] = recovered_source
            else:
                record["validation"] = None
        except (YaraDecError, OSError, ValueError) as exc:
            record["recovery_status"] = "error"
            record["error"] = str(exc)
        record["runtime_ns"] = time.perf_counter_ns() - started
        enriched.append(record)
    _write_jsonl(output, enriched)
    _write_mlx(mlx_dir, enriched)
    report = quality_report(enriched)
    report["exact_duplicate_binaries"] = duplicate_binaries
    report["compiler_version"] = compiler_version
    (root / "quality-report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def quality_report(records: list[dict[str, object]]) -> dict[str, object]:
    splits = Counter(str(record.get("split", "unknown")) for record in records)
    structures: dict[str, set[str]] = defaultdict(set)
    for record in records:
        structures[str(record.get("split", "unknown"))].add(
            str(record.get("structure", "unknown"))
        )
    structure_leaks: list[dict[str, object]] = []
    names = sorted(structures)
    for index, left in enumerate(names):
        for right in names[index + 1 :]:
            overlap = sorted(structures[left] & structures[right])
            if overlap:
                structure_leaks.append({"left": left, "right": right, "structures": overlap})
    complete = [record for record in records if record.get("recovery_status") == "complete"]
    validated = [record for record in complete if _has_full_agreement(record)]
    source_hashes = {record.get("source_sha256") for record in records}
    binary_hashes = {
        record.get("compiled_sha256")
        for record in records
        if record.get("compiled_sha256")
    }
    return {
        "records": len(records),
        "recovery_complete": len(complete),
        "recovery_rate": len(complete) / len(records) if records else 0.0,
        "behaviorally_agreed": len(validated),
        "behavioral_agreement_rate": len(validated) / len(records) if records else 0.0,
        "splits": dict(sorted(splits.items())),
        "structures_by_split": {
            name: sorted(values) for name, values in sorted(structures.items())
        },
        "structure_leaks": structure_leaks,
        "unique_source_hashes": len(source_hashes),
        "unique_compiled_hashes": len(binary_hashes),
        "training_authorized": False,
    }


def _add_recovery(record: dict[str, object], recovery: Recovery) -> None:
    record["recovery_status"] = "complete" if recovery.complete else "partial"
    record["decoded_instructions"] = [item.to_dict() for item in recovery.instructions]
    record["condition_code_sha256"] = hashlib.sha256(
        recovery.arena.section(CODE).data
    ).hexdigest()
    record["ir"] = _condition_dict(recovery.conditions)
    record["rules"] = [
        {
            "identifier": item.rule.identifier,
            "supported": item.supported,
            "reason": item.reason,
            "condition": None if item.condition is None else item.condition.to_dict(),
        }
        for item in recovery.outcomes
    ]
    if recovery.complete and recovery.outcomes[0].condition is not None:
        record["recovered_condition"] = render_expression(
            recovery.outcomes[0].condition,
            boolean=True,
        )


def _condition_dict(conditions: ConditionRecovery) -> dict[str, object]:
    return {
        "imports": conditions.imports,
        "rules": [
            {
                "rule_index": item.rule_index,
                "supported": item.supported,
                "reason": item.reason,
                "expression": None if item.expression is None else item.expression.to_dict(),
            }
            for item in conditions.rules
        ],
    }


def _samples(source_record: dict[str, object], recovery: Recovery) -> list[bytes]:
    samples: list[bytes] = []
    for item in recovery.outcomes:
        samples.extend(corpus_for(item.rule.strings, item.condition))
    encoded = source_record.get("targeted_samples_hex", [])
    if isinstance(encoded, list):
        for value in encoded:
            if isinstance(value, str):
                samples.append(bytes.fromhex(value))
    unique: list[bytes] = []
    seen: set[bytes] = set()
    for sample in samples:
        if sample not in seen:
            seen.add(sample)
            unique.append(sample)
    return unique


def _write_mlx(directory: Path, records: list[dict[str, object]]) -> None:
    streams = {
        split: (directory / f"{split}.jsonl").open("w", encoding="utf-8")
        for split in ("train", "valid", "test")
    }
    try:
        for record in records:
            if record.get("recovery_status") != "complete":
                continue
            validation = record.get("validation")
            if not isinstance(validation, dict) or validation.get("agreement_rate") != 1.0:
                continue
            split = str(record["split"])
            ir = json.dumps(record["ir"], sort_keys=True, separators=(",", ":"))
            example = {
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Recover one canonical YARA 4.5 condition from verified compiler IR. "
                            "Preserve every identifier, constant, operator, and string sigil."
                        ),
                    },
                    {"role": "user", "content": f"Recovered IR:\n{ir}"},
                    {"role": "assistant", "content": record["recovered_condition"]},
                ],
                "metadata": {
                    "identifier": record["identifier"],
                    "structure": record["structure"],
                    "compiled_sha256": record["compiled_sha256"],
                },
            }
            streams[split].write(json.dumps(example, sort_keys=True) + "\n")
    finally:
        for stream in streams.values():
            stream.close()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError(f"{path} contains a non-object record")
                records.append(value)
    return records


def _write_jsonl(path: Path, records: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record, sort_keys=True) + "\n")


def _has_full_agreement(record: dict[str, object]) -> bool:
    validation = record.get("validation")
    return isinstance(validation, dict) and validation.get("agreement_rate") == 1.0
