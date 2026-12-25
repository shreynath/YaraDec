#!/usr/bin/env python3
"""Verify and execute the frozen Phase 8 archive without the active source tree."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "build/release/yaradec-phase8-source.tar.gz"
RELEASE_MANIFEST = ROOT / "build/release/yaradec-phase8-snapshot.json"
OUTPUT = ROOT / "build/phase9/frozen-phase8/verification.json"
EXPECTED_ARCHIVE = "0a4f66b8e04f51085864c87caef83af27c0b808b9e3d82898133a08004e0a379"
EXPECTED_TREE = "d7ffb3d73db26affccd79413b9aec9b2815f39792f436c5ed6182d7f910667ca"
EXPECTED_YARA_COMMIT = "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8"
IMAGE = "yaradec-frozen:phase8"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run(command: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True)


def main() -> int:
    archive_hash = _sha256(ARCHIVE)
    release = json.loads(RELEASE_MANIFEST.read_text())
    checks: dict[str, bool] = {
        "archive_sha256": archive_hash == EXPECTED_ARCHIVE,
        "release_manifest_archive_sha256": release["archive_sha256"] == EXPECTED_ARCHIVE,
        "source_tree_sha256": release["source_tree_sha256"] == EXPECTED_TREE,
        "yara_version": release["target"]["yara_version"] == "4.5.8",
        "yara_commit": release["target"]["yara_commit"] == EXPECTED_YARA_COMMIT,
        "training_disabled": release["training_enabled"] is False,
        "original_corpus_revisions_preserved": len(release["external_sources"]) == 2,
    }
    build_result: subprocess.CompletedProcess[str] | None = None
    test_result: subprocess.CompletedProcess[str] | None = None
    embedded: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="yaradec-phase8-frozen-") as directory:
        temporary = Path(directory)
        with tarfile.open(ARCHIVE, "r:gz") as archive:
            manifest_member = archive.getmember("yaradec-phase8/SNAPSHOT_MANIFEST.json")
            manifest_file = archive.extractfile(manifest_member)
            if manifest_file is None:
                raise RuntimeError("snapshot manifest is not readable")
            embedded = json.load(manifest_file)
            archive.extractall(temporary, filter="data")
        checks["embedded_tree_sha256"] = embedded["source_tree_sha256"] == EXPECTED_TREE
        frozen_root = temporary / "yaradec-phase8"
        build_result = _run(
            [
                "docker",
                "build",
                "--platform",
                "linux/arm64",
                "--file",
                str(frozen_root / "docker/Dockerfile.cleanroom"),
                "--tag",
                IMAGE,
                str(frozen_root),
            ]
        )
        checks["standalone_image_build"] = build_result.returncode == 0
        if build_result.returncode == 0:
            # Compiled research fixtures are deliberately excluded from the archive.
            # Regenerate them with the pinned compiler before invoking the frozen suite.
            test_result = _run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--platform",
                    "linux/arm64",
                    IMAGE,
                    "bash",
                    "-lc",
                    "set -euo pipefail; "
                    "mkdir -p research/transformations/compiled; "
                    "for source in research/transformations/*.yar; do "
                    "name=$(basename \"$source\" .yar); "
                    "yarac \"$source\" \"research/transformations/compiled/${name}.yarc\"; "
                    "done; "
                    "bash scripts/cleanroom_verify.sh",
                ]
            )
            checks["standalone_test_execution"] = test_result.returncode == 0
        else:
            checks["standalone_test_execution"] = False
    inspect = _run(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"])
    report = {
        "schema": "yaradec.phase9-frozen-phase8-verification/v1",
        "archive": str(ARCHIVE.relative_to(ROOT)),
        "archive_sha256": archive_hash,
        "source_tree_sha256": release["source_tree_sha256"],
        "embedded_manifest_sha256": hashlib.sha256(
            (json.dumps(embedded, sort_keys=True) + "\n").encode()
        ).hexdigest(),
        "target": release["target"],
        "external_sources": release["external_sources"],
        "image": IMAGE,
        "image_id": inspect.stdout.strip() if inspect.returncode == 0 else None,
        "active_source_tree_mounted": False,
        "fixture_regeneration": (
            "exact 4.5.8 yarac regeneration required because generated .yarc fixtures "
            "are intentionally absent from the source archive"
        ),
        "checks": checks,
        "passed": all(checks.values()),
        "build_stderr_tail": (build_result.stderr[-4000:] if build_result else None),
        "test_stdout_tail": (test_result.stdout[-4000:] if test_result else None),
        "test_stderr_tail": (test_result.stderr[-4000:] if test_result else None),
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: value for key, value in report.items() if "tail" not in key}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
