"""Verify that every file frozen at the Phase 12 boundary is still unchanged."""

from __future__ import annotations

import hashlib
import json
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
    phase12 = ROOT / "build/phase12"
    baseline: dict[str, Any] = json.loads(
        (phase12 / "phase11-release-baseline.json").read_text()
    )
    manifest_path = phase12 / "phase11-evidence-manifest.json"
    manifest: dict[str, dict[str, Any]] = json.loads(manifest_path.read_text())
    mismatches: list[dict[str, Any]] = []
    checked_bytes = 0
    for relative, expected in manifest.items():
        path = ROOT / relative
        if not path.is_file():
            mismatches.append({"path": relative, "reason": "missing"})
            continue
        actual_bytes = path.stat().st_size
        actual_digest = digest(path)
        checked_bytes += actual_bytes
        if actual_bytes != expected["bytes"] or actual_digest != expected["sha256"]:
            mismatches.append(
                {
                    "path": relative,
                    "reason": "changed",
                    "expected_bytes": expected["bytes"],
                    "actual_bytes": actual_bytes,
                    "expected_sha256": expected["sha256"],
                    "actual_sha256": actual_digest,
                }
            )
    frozen_release = []
    for expected in baseline["frozen_release_files"]:
        path = phase12 / expected["name"]
        matched = (
            path.is_file()
            and path.stat().st_size == expected["bytes"]
            and digest(path) == expected["sha256"]
        )
        frozen_release.append({"name": expected["name"], "matched": matched})
    report = {
        "schema": "yaradec.phase12-preservation/v1",
        "date": "2026-11-26",
        "manifest_sha256_matched": (
            digest(manifest_path) == baseline["evidence_manifest_sha256"]
        ),
        "checked_files": len(manifest),
        "checked_bytes": checked_bytes,
        "mismatches": mismatches,
        "frozen_release": frozen_release,
    }
    report["passed"] = (
        report["manifest_sha256_matched"]
        and not mismatches
        and all(item["matched"] for item in frozen_release)
    )
    output = phase12 / "phase11-preservation-check.json"
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
