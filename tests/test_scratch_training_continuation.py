from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("mlx.core")

from scripts.audit_scratch_checkpoint import _split_rows
from scripts.export_scratch_model import export_bundle
from scripts.train_scratch_raw_to_yara import load_examples

from tests.test_patterns import compile_source


def dataset(tmp_path: Path, name: str, rows: list[tuple[str, str, str]]) -> dict[str, str]:
    directory = tmp_path / name
    directory.mkdir()
    records = []
    for identifier, split, condition in rows:
        compiled = compile_source(f"rule {identifier} {{ condition: {condition} }}")
        (directory / f"{identifier}.yarc").write_bytes(compiled)
        records.append(
            {
                "identifier": identifier,
                "structure": "uint8_equal",
                "split": split,
                "recovered_condition": condition,
                "recovery_status": "complete",
                "compiled_sha256": hashlib.sha256(compiled).hexdigest(),
            }
        )
    path = directory / "dataset.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in records))
    return {"dataset": str(path), "compiled_directory": str(directory)}


def test_supplement_preserves_base_split_and_rejects_held_out_condition(tmp_path: Path) -> None:
    base = dataset(
        tmp_path,
        "base",
        [
            ("A", "train", "uint8(0) == 2"),
            ("B", "valid", "uint8(0) == 3"),
            ("C", "test", "uint8(0) == 4"),
        ],
    )
    supplement = dataset(tmp_path, "extra", [("D", "train", "uint8(0) == 5")])
    config = {**base, "split_strategy": "original", "training_supplements": [supplement]}
    examples = load_examples(config, tmp_path, None)
    assert [(e.identifier, e.split) for e in examples] == [
        ("A", "train"),
        ("B", "valid"),
        ("C", "test"),
        ("D", "train"),
    ]
    overlap = dataset(tmp_path, "overlap", [("E", "train", "uint8(0) == 3")])
    with pytest.raises(ValueError, match="repeats a held-out condition"):
        load_examples({**config, "training_supplements": [overlap]}, tmp_path, None)


def test_supplements_cannot_supply_evaluation_rows(tmp_path: Path) -> None:
    base = dataset(tmp_path, "base", [("A", "train", "uint8(0) == 2")])
    supplement = dataset(tmp_path, "extra", [("D", "test", "uint8(0) == 5")])
    with pytest.raises(ValueError, match="training records only"):
        load_examples({**base, "training_supplements": [supplement]}, tmp_path, None)


def test_audit_uses_configured_original_splits() -> None:
    rows = [
        {"identifier": str(i), "structure": "one", "split": split}
        for i, split in enumerate(("train", "valid", "test"))
    ]
    splits = _split_rows(rows, "original")
    assert splits == {"validation": [rows[1]], "test": [rows[2]]}
    with pytest.raises(ValueError, match="unsupported split"):
        _split_rows(rows, "typo")


@pytest.mark.parametrize("metrics", [{}, {"total": 0, "exact": 0, "accepted": 0}])
def test_export_rejects_empty_audit_metrics(tmp_path: Path, metrics: dict[str, object]) -> None:
    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "provenance": {
                    "pretrained_weights": False,
                    "pretrained_tokenizer": False,
                }
            }
        )
    )
    checkpoint = tmp_path / "run/checkpoints/epoch-0001"
    checkpoint.mkdir(parents=True)
    weights = checkpoint / "model.safetensors"
    weights.write_bytes(b"fixture weights")
    (checkpoint / "state.json").write_text('{"epoch": 1}')
    audit = tmp_path / "audit.json"
    audit.write_text(
        json.dumps(
            {
                "schema": "yaradec.scratch-checkpoint-audit/v1",
                "complete": True,
                "source_exposed_to_inference": False,
                "checkpoint": str(checkpoint),
                "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
                "weights_sha256": hashlib.sha256(weights.read_bytes()).hexdigest(),
                "validation": metrics,
                "test": metrics,
            }
        )
    )
    with pytest.raises(ValueError, match="audit did not reach exact accepted validation"):
        export_bundle(config, checkpoint, tmp_path / "bundle", audit)
    assert not (tmp_path / "bundle").exists()
