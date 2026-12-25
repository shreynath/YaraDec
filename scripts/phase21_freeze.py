# ruff: noqa: E501
"""Create a write-once, content-addressed Phase 21 research baseline."""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build/phase21/baseline"


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    destination = OUT / "manifest.json"
    if destination.exists():
        raise SystemExit("baseline already frozen; refusing to replace it")
    history = {}
    excluded = []
    for name in (
        "phase16",
        "phase17",
        "phase18",
        "phase19",
        "phase19_2",
        "phase19_3",
        "phase20",
        "phase20_1",
    ):
        for path in sorted((ROOT / "build" / name).rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(ROOT).as_posix()
            if (
                any(x in path.parts for x in ("pgdata", "pgsock", "__pycache__"))
                or path.name.startswith("vm.")
                or path.name.startswith("vm-")
                or path.suffix == ".pid"
            ):
                excluded.append(relative)
                continue
            history[relative] = {"sha256": digest(path), "bytes": path.stat().st_size}
    implementation = {}
    for name in ("src", "tests", "scripts", "native", "configs", "schemas", "docker", "deploy"):
        for path in sorted((ROOT / name).rglob("*")):
            if (
                not path.is_file()
                or path.is_symlink()
                or "__pycache__" in path.parts
                or any(p.endswith(".egg-info") for p in path.parts)
            ):
                continue
            implementation[path.relative_to(ROOT).as_posix()] = {
                "sha256": digest(path),
                "bytes": path.stat().st_size,
            }
    for name in (
        "pyproject.toml",
        "MANIFEST.in",
        "requirements-lock.txt",
        "requirements-production-lock.txt",
    ):
        path = ROOT / name
        implementation[name] = {"sha256": digest(path), "bytes": path.stat().st_size}
    for path in sorted((ROOT / "docs").glob("PHASE*.md")):
        history[path.relative_to(ROOT).as_posix()] = {
            "sha256": digest(path),
            "bytes": path.stat().st_size,
        }
    shutil.copyfile(ROOT / "docs/PAPER_DRAFT.md", OUT / "paper-before-phase21.md")
    with tarfile.open(OUT / "implementation.tar.gz", "w:gz") as archive:
        for name in implementation:
            archive.add(ROOT / name, arcname=name, recursive=False)
    criteria = {
        "new_artifact_input": "publisher bytes only; no source ground truth supplied to recovery",
        "primary_cohort": "new independently published compiled databases with research permission and established exact compiler",
        "exploratory": "unknown compiler or license, diagnostic fixtures, new releases of development-exposed producers",
        "denominators": [
            "all acquired",
            "unique hashes",
            "compatible",
            "publishers",
            "rules",
            "strings",
            "parse",
            "render",
            "exact compile",
            "structural",
            "runtime",
            "unsupported",
            "resource failures",
        ],
        "header_compatibility": "classic YARA version 21 / 12 sections is necessary, not sufficient",
        "normalization": "frozen ruleset_diff.py; proof exceptions only with independently checked per-rule evidence",
        "native_execution": "untrusted arenas require current signed host-bound runsc attestation",
        "versions": {
            "4.5.2": "688268d83983a0d61bb68ef3d8dfd28102b7d1b4",
            "4.5.8": "84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8",
        },
        "model": "selected Phase 16 step-100 adapter, no training or tuning authorized by this protocol",
        "failure_policy": "retain first pass before any adaptation; unsupported and blocked are not successes",
        "scope": "canonical source, structural classifications, restricted proofs and finite runtime are separate; whole-scanner equivalence inconclusive",
    }
    record = {
        "schema": "yaradec.phase21-baseline/v1",
        "created_at": datetime.now(UTC).isoformat(),
        "workspace_git_revision": None,
        "revision_method": "content-addressed snapshot; no .git metadata",
        "history": history,
        "implementation": implementation,
        "criteria": criteria,
        "excluded_volatile_execution_state": excluded,
        "implementation_archive_sha256": digest(OUT / "implementation.tar.gz"),
        "paper_before_sha256": digest(OUT / "paper-before-phase21.md"),
        "immutability": "exclusive creation plus read-only mode and SHA-256 sidecar; tamper-evident local freeze, not WORM storage",
    }
    with destination.open("x") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")
    (OUT / "SHA256SUMS").write_text(
        "".join(
            f"{digest(p)}  {p.name}\n"
            for p in sorted(OUT.iterdir())
            if p.is_file() and p.name != "SHA256SUMS"
        )
    )
    for path in OUT.iterdir():
        if path.is_file():
            path.chmod(0o444)
    print(
        json.dumps(
            {
                "history_files": len(history),
                "implementation_files": len(implementation),
                "manifest_sha256": digest(destination),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
