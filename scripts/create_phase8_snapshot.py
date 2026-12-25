#!/usr/bin/env python3
"""Create a deterministic, redistributable Phase 8 source snapshot."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import stat
import tarfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build" / "release" / "yaradec-phase8-source.tar.gz"
MANIFEST_OUTPUT = ROOT / "build" / "release" / "yaradec-phase8-snapshot.json"
ROOT_FILES = {
    ".gitignore",
    "LICENSE",
    "README.md",
    "pyproject.toml",
    "requirements-lock.txt",
}
ROOT_DIRECTORIES = {
    ".cursor",
    "configs",
    "docker",
    "docs",
    "native",
    "research",
    "scripts",
    "src",
    "tests",
}


def _included(path: Path) -> bool:
    relative = path.relative_to(ROOT)
    if len(relative.parts) == 1:
        return relative.name in ROOT_FILES
    if relative.parts[0] not in ROOT_DIRECTORIES:
        return False
    if "__pycache__" in relative.parts or path.suffix in {".pyc", ".pyo"}:
        return False
    if relative.parts[:2] == ("research", "transformations") and path.suffix == ".yarc":
        return False
    return path.is_file()


def _files() -> list[Path]:
    return sorted(
        (path for path in ROOT.rglob("*") if _included(path)),
        key=lambda path: path.relative_to(ROOT).as_posix(),
    )


def _tree_hash(records: list[dict[str, Any]]) -> str:
    digest = hashlib.sha256()
    for record in records:
        digest.update(str(record["path"]).encode())
        digest.update(b"\0")
        digest.update(str(record["sha256"]).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def main() -> int:
    files = _files()
    records = []
    for path in files:
        data = path.read_bytes()
        records.append(
            {
                "path": path.relative_to(ROOT).as_posix(),
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "executable": bool(path.stat().st_mode & stat.S_IXUSR),
            }
        )
    external = json.loads((ROOT / "configs" / "external_sources.json").read_text())
    manifest = {
        "schema": "yaradec.phase8-source-snapshot/v1",
        "release": "phase8",
        "git_commit": None,
        "git_commit_reason": "the YARA workspace and its parent are not Git repositories",
        "source_tree_sha256": _tree_hash(records),
        "file_count": len(records),
        "files": records,
        "target": {
            "yara_version": "4.5.8",
            "yara_commit": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
            "arena_version": 21,
            "container_base": "ubuntu:24.04",
        },
        "external_sources": external["sources"],
        "external_sources_redistributed": False,
        "synthetic": {"seed": 458, "records": 1000},
        "pattern_synthetic": {"seed": 5458},
        "training_enabled": False,
        "excluded": [
            "Git metadata (absent)",
            "build outputs and compiled binaries",
            "external corpora and third-party rule source",
            "virtual environments, caches, local secrets, and model data",
        ],
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path, record in zip(files, records, strict=True):
            data = path.read_bytes()
            info = tarfile.TarInfo(f"yaradec-phase8/{record['path']}")
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mode = 0o755 if record["executable"] else 0o644
            archive.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo("yaradec-phase8/SNAPSHOT_MANIFEST.json")
        info.size = len(manifest_bytes)
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        info.uname = "root"
        info.gname = "root"
        info.mode = 0o644
        archive.addfile(info, io.BytesIO(manifest_bytes))
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            compressed.write(tar_buffer.getvalue())
    archive_hash = hashlib.sha256(OUTPUT.read_bytes()).hexdigest()
    release_record = {
        **manifest,
        "archive": str(OUTPUT.relative_to(ROOT)),
        "archive_sha256": archive_hash,
        "archive_size": OUTPUT.stat().st_size,
    }
    MANIFEST_OUTPUT.write_text(json.dumps(release_record, indent=2, sort_keys=True) + "\n")
    summary = {key: value for key, value in release_record.items() if key != "files"}
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
