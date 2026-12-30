"""Export a verified scratch-model checkpoint as a self-describing bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from yaradec.training.decoding_constraints import constraint_manifest
from yaradec.training.input_tokens import BYTE_INPUT, input_codec_manifest
from yaradec.training.target_tokens import BYTE_TARGET, target_codec_manifest


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_target_event(log_path: Path, checkpoint: Path) -> dict[str, Any]:
    events = [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]
    matches = [
        event
        for event in events
        if event.get("event") == "target_reached"
        and Path(str(event.get("path"))).resolve() == checkpoint.resolve()
    ]
    if len(matches) != 1:
        raise ValueError("checkpoint must have exactly one target_reached event")
    event = matches[0]
    for split in ("generation_validation", "generation_test"):
        metrics = event.get(split)
        if not isinstance(metrics, dict) or not (
            type(metrics.get("total")) is int
            and metrics["total"] > 0
            and metrics.get("exact") == metrics["total"]
        ):
            raise ValueError(f"checkpoint did not reach exact {split}")
    return event


def export_bundle(
    config_path: Path,
    checkpoint: Path,
    output: Path,
    audit_path: Path | None = None,
) -> dict[str, Any]:
    config = json.loads(config_path.read_text())
    provenance = config.get("provenance", {})
    if provenance.get("pretrained_weights") is not False:
        raise ValueError("scratch bundle cannot contain pretrained weights")
    if provenance.get("pretrained_tokenizer") is not False:
        raise ValueError("scratch bundle cannot contain a pretrained tokenizer")
    weights = checkpoint / "model.safetensors"
    state_path = checkpoint / "state.json"
    if not weights.is_file() or not state_path.is_file():
        raise ValueError("checkpoint is missing model weights or state")
    run_dir = checkpoint.parent.parent
    state = json.loads(state_path.read_text())
    if audit_path is None:
        target = _read_target_event(run_dir / "training.jsonl", checkpoint)
        validation = target["generation_validation"]
        test = target["generation_test"]
        evidence_epoch = int(target.get("epoch", -2))
        decoding = {"strategy": "greedy", "beam_width": 1}
    else:
        audit = json.loads(audit_path.read_text())
        if audit.get("schema") != "yaradec.scratch-checkpoint-audit/v1":
            raise ValueError("unsupported scratch checkpoint audit")
        if audit.get("complete", True) is not True:
            raise ValueError("incomplete scratch checkpoint audit")
        if audit.get("source_exposed_to_inference") is not False:
            raise ValueError("audit must attest source-hidden inference")
        if Path(str(audit.get("checkpoint"))).resolve() != checkpoint.resolve():
            raise ValueError("audit checkpoint does not match export checkpoint")
        if audit.get("config_sha256") != _sha256(config_path):
            raise ValueError("audit configuration hash mismatch")
        if audit.get("weights_sha256") != _sha256(weights):
            raise ValueError("audit weights hash mismatch")
        validation = audit.get("validation")
        test = audit.get("test")
        for split, metrics in (("validation", validation), ("test", test)):
            if not isinstance(metrics, dict) or not (
                type(metrics.get("total")) is int
                and metrics["total"] > 0
                and metrics.get("exact") == metrics.get("accepted") == metrics["total"]
            ):
                raise ValueError(f"audit did not reach exact accepted {split}")
        evidence_epoch = int(audit.get("checkpoint_epoch", -2))
        decoding = {
            "strategy": "greedy-then-bounded-beam-with-bytecode-verification",
            "beam_width": int(audit["beam_width"]),
        }
    if int(state.get("epoch", -1)) != evidence_epoch:
        raise ValueError("checkpoint state and validation evidence disagree on epoch")
    if output.exists():
        raise FileExistsError(f"refusing to overwrite existing bundle: {output}")

    manifest: dict[str, Any] = {
        "schema": "yaradec.scratch-condition-model/v1",
        "name": config["name"],
        "checkpoint_epoch": int(state["epoch"]),
        "parameters": int(json.loads((run_dir / "run.json").read_text())["parameters"]),
        "initialization": "random",
        "pretrained_weights": False,
        "pretrained_tokenizer": False,
        "vocabulary": "bytes 0-255 plus PAD/BOS/EOS"
        if config["training"].get("target_tokenization", BYTE_TARGET) == BYTE_TARGET
        else "ASCII bytes plus project-defined YARA lexemes and PAD/BOS/EOS",
        "target_codec": target_codec_manifest(
            config["training"].get("target_tokenization", BYTE_TARGET)
        ),
        "input_representation": provenance["input"],
        "input_codec": input_codec_manifest(
            config["training"].get("input_tokenization", BYTE_INPUT)
        ),
        "decoding_constraints": constraint_manifest(config["training"]),
        "target_representation": provenance["target"],
        "validation": validation,
        "test": test,
        "decoding": decoding,
        "files": {
            "config.json": _sha256(config_path),
            "model.safetensors": _sha256(weights),
        },
    }
    if audit_path is not None:
        manifest["files"]["audit.json"] = _sha256(audit_path)

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f".{output.name}.", dir=output.parent) as scratch:
        temporary = Path(scratch) / output.name
        temporary.mkdir()
        shutil.copy2(config_path, temporary / "config.json")
        shutil.copy2(weights, temporary / "model.safetensors")
        if audit_path is not None:
            shutil.copy2(audit_path, temporary / "audit.json")
        (temporary / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        temporary.replace(output)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--audit", type=Path)
    args = parser.parse_args()
    manifest = export_bundle(args.config, args.checkpoint, args.output, args.audit)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
