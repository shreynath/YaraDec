"""Freeze the pre-Phase-16 product and Phase 15 evidence before new evaluation."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build/phase16"


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def inventory(paths: list[Path]) -> dict[str, dict[str, Any]]:
    files: list[Path] = []
    for path in paths:
        files.extend(path.rglob("*") if path.is_dir() else [path])
    return {
        path.relative_to(ROOT).as_posix(): {"sha256": digest(path), "bytes": path.stat().st_size}
        for path in sorted(set(files))
        if path.is_file()
        and not path.is_symlink()
        and "__pycache__" not in path.parts
        and path.suffix not in {".pyc", ".pyo"}
    }


def aggregate(items: dict[str, dict[str, Any]]) -> str:
    value = hashlib.sha256()
    for name, record in sorted(items.items()):
        value.update(f"{record['sha256']}  {name}\n".encode())
    return value.hexdigest()


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    product = inventory(
        [
            ROOT / "src",
            ROOT / "pyproject.toml",
            ROOT / "requirements-lock.txt",
            ROOT / "requirements-production-lock.txt",
            ROOT / "configs/mlx_lora_qwen.yaml",
        ]
    )
    phase15 = inventory([ROOT / "build/phase15"])
    report = {
        "schema": "yaradec.phase16-baseline-freeze/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "candidate": "0.5.0rc1",
        "product_source_sha256": aggregate(product),
        "phase15_evidence_sha256": aggregate(phase15),
        "product_files": product,
        "phase15_files": phase15,
        "model_state": {
            "training_performed": False,
            "specialized_adapter_present": False,
            "configured_model": "mlx-community/Qwen2.5-0.5B-Instruct-4bit",
            "configured_training_enabled": False,
        },
        "policies": {
            "deterministic_decompiler_authoritative": True,
            "target": "YARA 4.5.8 arena v21",
            "native_untrusted_runtime_requires_attested_gvisor": True,
        },
    }
    path = OUTPUT / "baseline-freeze.json"
    if path.exists():
        existing = json.loads(path.read_text())
        if (
            existing["product_source_sha256"] != report["product_source_sha256"]
            or existing["phase15_evidence_sha256"] != report["phase15_evidence_sha256"]
        ):
            raise SystemExit("frozen Phase 16 baseline no longer matches")
    else:
        path.write_text(json.dumps(report, indent=2) + "\n")
        path.chmod(0o444)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
