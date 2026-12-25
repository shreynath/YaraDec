"""Verify the immutable Phase 10 baseline and all frozen Phase 9 evidence."""

from __future__ import annotations

import hashlib
import json
import stat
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
    freeze_path = ROOT / "build/phase10/phase9-freeze.json"
    baseline_path = ROOT / "build/phase11/phase10-release-baseline.json"
    archive_path = ROOT / "build/phase11/phase10-release-baseline.tar.gz"
    freeze: dict[str, Any] = json.loads(freeze_path.read_text())
    baseline: dict[str, Any] = json.loads(baseline_path.read_text())
    missing = []
    mismatched = []
    for name, expected in freeze["evidence"].items():
        path = ROOT / name
        if not path.is_file():
            missing.append(name)
        elif digest(path) != expected:
            mismatched.append(name)
    expected_archive = baseline["phase10_archive_sha256"]
    archive_hash = digest(archive_path)
    manifest_mode = stat.S_IMODE(baseline_path.stat().st_mode)
    archive_mode = stat.S_IMODE(archive_path.stat().st_mode)
    checks = {
        "frozen_evidence_count_2099": len(freeze["evidence"]) == 2099,
        "frozen_evidence_all_present": not missing,
        "frozen_evidence_all_match": not mismatched,
        "phase10_archive_hash_matches": archive_hash == expected_archive,
        "phase10_manifest_read_only": manifest_mode & 0o222 == 0,
        "phase10_archive_read_only": archive_mode & 0o222 == 0,
        "baseline_records_frozen_count": baseline["frozen_evidence_files"] == 2099,
    }
    report = {
        "schema": "yaradec.phase11-preservation/v1",
        "checks": checks,
        "passed": all(checks.values()),
        "phase9_frozen_evidence_files": len(freeze["evidence"]),
        "missing": missing,
        "mismatched": mismatched,
        "phase10_archive_sha256": archive_hash,
        "phase10_release_hashes": baseline["phase10_release"],
        "phase10_source_files": baseline["source_files"],
    }
    output = ROOT / "build/phase11/preservation-check.json"
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
