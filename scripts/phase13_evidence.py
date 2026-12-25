"""Freeze once, then verify the complete Phase 12 evidence boundary."""

from __future__ import annotations

import argparse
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


def freeze(manifest_path: Path) -> None:
    evidence: dict[str, dict[str, Any]] = {}
    for path in sorted((ROOT / "build/phase12").rglob("*")):
        if path.is_file() and not path.is_symlink():
            evidence[path.relative_to(ROOT).as_posix()] = {
                "sha256": digest(path),
                "bytes": path.stat().st_size,
            }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("x") as target:
        target.write(json.dumps(evidence, sort_keys=True) + "\n")
    for name in ("yaradec-0.4.0.tar.gz", "yaradec-0.4.0-py3-none-any.whl"):
        source = ROOT / "build/phase12/release" / name
        target = manifest_path.parent / ("phase12-" + name)
        shutil.copyfile(source, target)
        target.chmod(0o444)
    manifest_path.chmod(0o444)


def verify(manifest_path: Path, output: Path) -> None:
    expected: dict[str, dict[str, Any]] = json.loads(manifest_path.read_text())
    mismatches = []
    checked_bytes = 0
    for relative, record in expected.items():
        path = ROOT / relative
        if not path.is_file():
            mismatches.append({"path": relative, "reason": "missing"})
            continue
        checked_bytes += path.stat().st_size
        if path.stat().st_size != record["bytes"] or digest(path) != record["sha256"]:
            mismatches.append({"path": relative, "reason": "changed"})
    report = {
        "schema": "yaradec.phase13-evidence-preservation/v1",
        "date": "2026-11-26",
        "manifest_sha256": digest(manifest_path),
        "checked_files": len(expected),
        "checked_bytes": checked_bytes,
        "mismatches": mismatches,
        "passed": not mismatches,
    }
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if mismatches:
        raise SystemExit(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("freeze", "verify"))
    args = parser.parse_args()
    phase13 = ROOT / "build/phase13"
    manifest = phase13 / "phase12-evidence-manifest.json"
    if args.action == "freeze":
        freeze(manifest)
    verify(manifest, phase13 / "phase12-preservation-check.json")


if __name__ == "__main__":
    main()
