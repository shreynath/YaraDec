"""Freeze the completed Phase 11 release and evidence before Phase 12 changes."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def main() -> None:
    source = ROOT / "build/phase11"
    target = ROOT / "build/phase12"
    target.mkdir(parents=True, exist_ok=True)
    evidence: dict[str, dict[str, Any]] = {}
    for path in sorted(source.rglob("*")):
        if path.is_file() and not path.is_symlink():
            evidence[path.relative_to(ROOT).as_posix()] = {
                "sha256": digest(path),
                "bytes": path.stat().st_size,
            }
    evidence_manifest = target / "phase11-evidence-manifest.json"
    evidence_manifest.write_text(json.dumps(evidence, sort_keys=True) + "\n")
    release_manifest = source / "release/manifest.json"
    release: dict[str, Any] = json.loads(release_manifest.read_text())
    frozen_files = []
    for name in ("yaradec-0.3.0.tar.gz", "yaradec-0.3.0-py3-none-any.whl"):
        original = source / "release" / name
        frozen = target / ("phase11-" + name)
        shutil.copyfile(original, frozen)
        frozen.chmod(0o444)
        frozen_files.append(
            {"name": frozen.name, "sha256": digest(frozen), "bytes": frozen.stat().st_size}
        )
    report = {
        "schema": "yaradec.phase11-baseline/v1",
        "created_at": "2026-11-26",
        "phase11_version": release["version"],
        "phase11_evidence_files": len(evidence),
        "phase11_evidence_bytes": sum(item["bytes"] for item in evidence.values()),
        "evidence_manifest_sha256": digest(evidence_manifest),
        "release_manifest_sha256": digest(release_manifest),
        "frozen_release_files": frozen_files,
        "phase11_native_isolation_attested": release["native_runtime"][
            "untrusted_isolation_attested"
        ],
        "phase11_published": release["published"],
    }
    baseline = target / "phase11-release-baseline.json"
    baseline.write_text(json.dumps(report, indent=2) + "\n")
    evidence_manifest.chmod(0o444)
    baseline.chmod(0o444)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
