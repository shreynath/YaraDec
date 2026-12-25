"""Create a deterministic local Phase 16 research/model package."""

from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build" / "phase16"
MODEL = BUILD / "model" / "YaraDec-IR-1.5B-v0.1"
OUTPUT = BUILD / "release"
ARCHIVE = OUTPUT / "YaraDec-IR-1.5B-v0.1-research-package.zip"
MANIFEST = OUTPUT / "manifest.json"
BASE_ID = "mlx-community/Qwen2.5-Coder-1.5B-Instruct-4bit"
BASE_REVISION = "b3252a2f97102b1fb1571fec2c9b27219a8536be"
BASE_SHA256 = "daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58"

FILES = (
    "configs/phase16_yaradec_ir_lora.yaml",
    "docs/PHASE16_MODEL_CARD.md",
    "docs/PHASE16_PUBLIC_ARTIFACTS.md",
    "docs/PHASE16_REPRODUCIBILITY.md",
    "docs/PHASE16_DELIVERABLE_MATRIX.md",
    "docs/PHASE16_REPORT.md",
    "docs/PAPER_DRAFT.md",
    "scripts/phase16_model_dataset.py",
    "scripts/phase16_model_eval.py",
    "scripts/phase16_hybrid_workflow.py",
    "src/yaradec/reconstruction/mlx_local.py",
    "build/phase16/baseline-freeze.json",
    "build/phase16/public-artifacts/inventory.json",
    "build/phase16/public-first-pass.json",
    "build/phase16/mlx-environment-freeze.txt",
    "build/phase16/model/dataset/manifest.json",
    "build/phase16/model/base-evaluation.json",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/selected/adapter_config.json",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/selected/adapters.safetensors",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/training.log",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/heldout-evaluation.json",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/test-loss.log",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/model-inspect.json",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/new-heldout-base-repair.json",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/new-heldout-trained-repair.json",
    "build/phase16/model/YaraDec-IR-1.5B-v0.1/new-heldout-explanation.json",
    "build/phase16/hybrid-workflow/report.json",
    "build/phase16/hybrid-workflow/Synthetic_000999.recovered.yar",
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    info.create_system = 3
    return info


def main() -> None:
    missing = [name for name in FILES if not (ROOT / name).is_file()]
    if missing:
        raise FileNotFoundError(f"package inputs are missing: {missing}")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    file_records: dict[str, dict[str, Any]] = {}
    for name in sorted(FILES):
        path = ROOT / name
        file_records[name] = {"sha256": digest(path), "bytes": path.stat().st_size}
    package_metadata = {
        "schema": "yaradec.phase16-research-package/v1",
        "name": "YaraDec-IR-1.5B-v0.1",
        "base_model": {
            "identity": BASE_ID,
            "revision": BASE_REVISION,
            "model_weight_sha256": BASE_SHA256,
            "license": "Apache-2.0",
            "bundled": False,
            "reason": "referenced to avoid duplicating the 828 MB local base weight",
        },
        "selected_adapter_sha256": file_records[
            "build/phase16/model/YaraDec-IR-1.5B-v0.1/selected/adapters.safetensors"
        ]["sha256"],
        "files": file_records,
        "public_artifact_bytes_bundled": False,
        "network_required_for_inference_after_base_is_present": False,
    }
    metadata_bytes = (json.dumps(package_metadata, indent=2) + "\n").encode()
    with zipfile.ZipFile(ARCHIVE, "w", allowZip64=True) as archive:
        archive.writestr(zip_info("PACKAGE-MANIFEST.json"), metadata_bytes)
        for name in sorted(FILES):
            archive.writestr(zip_info(name), (ROOT / name).read_bytes())
    manifest = {
        **package_metadata,
        "created_at": datetime.now(UTC).isoformat(),
        "archive": ARCHIVE.relative_to(ROOT).as_posix(),
        "archive_sha256": digest(ARCHIVE),
        "archive_bytes": ARCHIVE.stat().st_size,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
