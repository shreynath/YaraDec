"""Build leakage-grouped YaraDec-IR multitask data from compiler-verified records."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "build/synthetic/seed-458-count-1000/dataset.jsonl"
OUTPUT = ROOT / "build/phase16/model/dataset"
SPLITS = ("train", "valid", "test")
OPERATORS = re.compile(r"(?<!\w)(>=|<=|==|!=|and|or|not|%|&|<|>)(?!\w)")
SYSTEM = (
    "You are YaraDec-IR, a local compiler-guided assistant. Output one compact JSON object. "
    "Never invent symbols, constants, modules, functions, or threat attribution. Abstain when "
    "the supplied evidence is insufficient."
)

EXPLANATIONS = {
    "filesize_lt": "Checks whether the input size is below a fixed integer bound.",
    "filesize_interval": "Checks whether the input size lies inside a bounded interval.",
    "uint8_equal": "Reads one byte at a fixed offset and compares it with an integer.",
    "uint16_arithmetic": "Reads a little-endian word, applies integer arithmetic, and compares it.",
    "bitwise_mask": "Masks a byte read and compares the retained bits.",
    "string_boolean": "Combines presence and absence tests for named strings.",
    "string_count": "Requires a minimum number of matches for a named string.",
    "string_at": "Requires a named string to match at a fixed offset.",
    "string_in": "Requires a named string to match inside a bounded offset range.",
    "two_of_explicit": "Requires a threshold number of strings from an explicit set.",
    "all_of_them": "Requires every string declared by the rule.",
    "nested_and_or": "Combines named-string predicates with nested Boolean logic.",
    "integer_modulo": "Applies integer remainder arithmetic to a byte read.",
    "big_endian_read": "Reads a big-endian word and compares it with an integer.",
    "quantified_with_filesize": "Combines a file-size bound with a quantified string-set test.",
    "string_set_iteration": "Iterates over a string set and evaluates match properties.",
    "text_enumeration_iteration": "Iterates over a text collection and evaluates a text predicate.",
    "string_positions": "Combines string count, first-match offset, and match-length constraints.",
    "integer_range_iteration": (
        "Iterates over an integer range and evaluates a byte-read predicate."
    ),
    "nested_loop_boolean": "Combines a file-size bound with nested iteration and Boolean logic.",
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compact(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def load_records() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with SOURCE.open() as stream:
        for line in stream:
            if line.strip():
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError("dataset record is not an object")
                records.append(value)
    return records


def task_a(record: dict[str, Any]) -> dict[str, Any]:
    answer = {"condition": record["recovered_condition"], "task": "ir_to_condition"}
    return example(
        record,
        "A",
        "Render one canonical YARA 4.5 condition from this verified typed IR:\n"
        + compact(record["ir"]),
        answer,
    )


def task_b(record: dict[str, Any]) -> dict[str, Any]:
    condition = str(record["recovered_condition"])
    matches = list(OPERATORS.finditer(condition))
    if record["index"] % 10 == 0 or not matches:
        prompt = {
            "allowed_node_types": [],
            "compiler_error": "required source detail was erased during compilation",
            "partial_condition": "<HOLE>",
            "protected_constants": [],
            "protected_symbols": [],
        }
        answer = {"action": "abstain", "reason": "information_not_recoverable"}
        category = "synthetic_negative"
    else:
        match = matches[record["index"] % len(matches)]
        partial = condition[: match.start()] + "<HOLE>" + condition[match.end() :]
        expression = record["ir"]["rules"][0]["expression"]
        prompt = {
            "allowed_node_types": sorted(node_kinds(expression)),
            "compiler_error": "localized operator hole",
            "partial_condition": partial,
            "protected_constants": sorted(constants(expression), key=str),
            "protected_symbols": sorted(symbols(expression)),
            "typed_ir": record["ir"],
        }
        answer = {"action": "replace", "value": match.group(0)}
        category = "synthetic_recoverable"
    item = example(record, "B", "Repair only the marked hole:\n" + compact(prompt), answer)
    item["metadata"]["repair_category"] = category
    item["metadata"]["compiler_verified_target"] = True
    return item


def task_c(record: dict[str, Any]) -> dict[str, Any]:
    structure = str(record["structure"])
    answer = {
        "ambiguity": "Canonical source may differ from the author's original spelling.",
        "condition": record["recovered_condition"],
        "summary": EXPLANATIONS[structure],
        "task": "explain",
        "threat_attribution": None,
    }
    prompt = {
        "condition": record["recovered_condition"],
        "typed_ir": record["ir"],
    }
    return example(
        record,
        "C",
        "Explain only the recovered detection logic:\n" + compact(prompt),
        answer,
    )


def task_d(record: dict[str, Any]) -> dict[str, Any]:
    return example(
        record,
        "D_EXPERIMENTAL",
        "Infer a typed-IR candidate from validated bounded disassembly:\n"
        + compact(record["decoded_instructions"]),
        {"ir": record["ir"], "task": "disassembly_to_ir"},
    )


def example(
    record: dict[str, Any], task: str, prompt: str, answer: dict[str, Any]
) -> dict[str, Any]:
    return {
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": compact(answer)},
        ],
        "metadata": {
            "compiled_sha256": record["compiled_sha256"],
            "compiler_version": record["compiler_version"],
            "difficulty": record["difficulty"],
            "identifier": record["identifier"],
            "source_provenance": "seeded_class_c_compiler_verified",
            "split": record["split"],
            "structure": record["structure"],
            "task": task,
            "validation_status": "exact_compilation_and_behavioral_agreement",
        },
    }


def walk(node: object) -> list[dict[str, Any]]:
    if not isinstance(node, dict):
        return []
    children = [node]
    for child in node.get("args", []):
        children.extend(walk(child))
    return children


def node_kinds(node: object) -> set[str]:
    return {str(item["kind"]) for item in walk(node)}


def constants(node: object) -> set[int | float | str]:
    return {
        value
        for item in walk(node)
        if item.get("kind") in {"int", "float"}
        and isinstance((value := item.get("value")), (int, float, str))
    }


def symbols(node: object) -> set[str]:
    return {
        value
        for item in walk(node)
        if item.get("kind") in {"string", "loop_var"}
        and isinstance((value := item.get("value")), str)
    }


def main() -> None:
    records = load_records()
    if len(records) != 1000:
        raise ValueError(f"expected frozen 1000-record corpus, found {len(records)}")
    if any(
        record.get("recovery_status") != "complete"
        or record.get("validation", {}).get("agreement_rate") != 1.0
        for record in records
    ):
        raise ValueError("source corpus contains an unverified record")
    structures: dict[str, set[str]] = defaultdict(set)
    for record in records:
        structures[str(record["split"])].add(str(record["structure"]))
    if any(
        structures[left] & structures[right]
        for index, left in enumerate(SPLITS)
        for right in SPLITS[index + 1 :]
    ):
        raise ValueError("semantic structure leaked between splits")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    streams = {split: (OUTPUT / f"{split}.jsonl").open("w") for split in SPLITS}
    experimental = (OUTPUT / "experimental-disassembly-to-ir.jsonl").open("w")
    counts: Counter[str] = Counter()
    hashes: dict[str, set[str]] = defaultdict(set)
    try:
        for record in records:
            split = str(record["split"])
            for builder in (task_a, task_b, task_c):
                item = builder(record)
                streams[split].write(json.dumps(item, sort_keys=True) + "\n")
                counts[f"{split}:{item['metadata']['task']}"] += 1
                hashes[split].add(str(record["compiled_sha256"]))
            experimental.write(json.dumps(task_d(record), sort_keys=True) + "\n")
    finally:
        for stream in streams.values():
            stream.close()
        experimental.close()

    split_hashes = {split: digest((OUTPUT / f"{split}.jsonl").read_bytes()) for split in SPLITS}
    manifest = {
        "schema": "yaradec.ir-training-dataset/v1",
        "name": "YaraDec-IR compiler-verified multitask v0.1",
        "source_dataset": SOURCE.relative_to(ROOT).as_posix(),
        "source_records": len(records),
        "supervised_examples": sum(counts.values()),
        "experimental_task_d_examples": len(records),
        "counts": dict(sorted(counts.items())),
        "unique_compiled_hashes": {split: len(values) for split, values in hashes.items()},
        "structures": {split: sorted(values) for split, values in structures.items()},
        "structure_leakage": False,
        "exact_hash_leakage": any(
            hashes[left] & hashes[right]
            for index, left in enumerate(SPLITS)
            for right in SPLITS[index + 1 :]
        ),
        "file_sha256": split_hashes,
        "compiler": "YARA 4.5.8",
        "source_provenance": "Class C synthetic; generated before public-artifact acquisition",
        "public_artifacts_included": False,
        "training_authorized_by_phase16": True,
        "limitations": [
            "Tasks B and C use controlled synthetic labels, not naturally occurring user failures.",
            "Task D is experimental and excluded from the primary fine-tuning run.",
            "The corpus covers 20 grouped semantic structures, not all YARA constructs.",
        ],
    }
    manifest["splits"] = {
        split: sum(value for key, value in counts.items() if key.startswith(split + ":"))
        for split in SPLITS
    }
    if manifest["exact_hash_leakage"]:
        raise ValueError("compiled hash leaked between splits")
    (OUTPUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
