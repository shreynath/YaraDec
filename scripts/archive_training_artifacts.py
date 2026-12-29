"""Archive generated training artifacts to verified GitHub Release assets."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MAX_ASSET_BYTES = 2_000_000_000


def _run(*args: str, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=True,
        text=True,
        capture_output=capture,
        cwd=ROOT,
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _asset_name(kind: str, *parts: str) -> str:
    safe = [part.replace("/", "--").replace(" ", "-") for part in parts]
    return "--".join((kind, *safe)) + ".tar.zst"


def _create_archive(source: Path, archive: Path) -> None:
    # A 512-MiB window can compress repeated best-weight snapshots together.
    # Keep ordinary tar files, not links or external-reference delta archives.
    with subprocess.Popen(
        ["tar", "-cf", "-", "-C", str(source.parent), source.name],
        stdout=subprocess.PIPE,
    ) as process:
        assert process.stdout is not None
        try:
            with archive.open("wb") as stream:
                subprocess.run(
                    ["zstd", "-q", "--long=29", "-T2", "-c"],
                    stdin=process.stdout,
                    stdout=stream,
                    check=True,
                )
        finally:
            process.stdout.close()
        if process.wait() != 0:
            raise RuntimeError(f"tar failed while archiving {source}")


def _remote_asset(repo: str, tag: str, name: str) -> dict[str, Any]:
    result = _run(
        "gh",
        "release",
        "view",
        tag,
        "--repo",
        repo,
        "--json",
        "assets",
        capture=True,
    )
    release = json.loads(result.stdout)
    for asset in release.get("assets", []):
        if asset.get("name") == name:
            return dict(asset)
    raise RuntimeError(f"uploaded release asset is missing: {name}")


def _record(manifest: Path, value: dict[str, Any]) -> None:
    manifest.parent.mkdir(parents=True, exist_ok=True)
    with manifest.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(value, sort_keys=True) + "\n")
        stream.flush()


def _upload(repo: str, tag: str, archive: Path, attempts: int = 12) -> None:
    for attempt in range(1, attempts + 1):
        try:
            _run(
                "gh",
                "release",
                "upload",
                tag,
                str(archive),
                "--repo",
                repo,
                "--clobber",
            )
        except subprocess.CalledProcessError:
            if attempt == attempts:
                raise
            delay = min(60, 5 * (2 ** (attempt - 1)))
            print(
                json.dumps(
                    {
                        "event": "upload_retry",
                        "asset": archive.name,
                        "attempt": attempt,
                        "delay_seconds": delay,
                    }
                ),
                flush=True,
            )
            time.sleep(delay)
        else:
            return


def _archive_upload_verify(
    source: Path,
    *,
    asset_name: str,
    repo: str,
    tag: str,
    manifest: Path,
    prune: bool,
    staging: Path,
) -> None:
    if not source.exists():
        return
    archive = staging / asset_name
    if archive.exists():
        archive.unlink()
    _create_archive(source, archive)
    size = archive.stat().st_size
    if size > MAX_ASSET_BYTES:
        raise RuntimeError(f"archive exceeds GitHub's per-asset limit ({size} bytes): {source}")
    digest = _sha256(archive)
    _upload(repo, tag, archive)
    remote = _remote_asset(repo, tag, asset_name)
    if int(remote.get("size", -1)) != size:
        raise RuntimeError(f"remote size mismatch for {asset_name}")
    remote_digest = remote.get("digest")
    if remote_digest != f"sha256:{digest}":
        raise RuntimeError(f"remote SHA-256 mismatch for {asset_name}")
    _record(
        manifest,
        {
            "archived_at": datetime.now(UTC).isoformat(),
            "asset": asset_name,
            "asset_api_url": remote.get("apiUrl"),
            "asset_browser_url": remote.get("url"),
            "bytes": size,
            "release_tag": tag,
            "remote_digest": remote_digest,
            "sha256": digest,
            "source": str(source.relative_to(ROOT)),
            "compression_window_log": 29,
        },
    )
    archive.unlink()
    if prune:
        if source.is_dir():
            shutil.rmtree(source)
        else:
            source.unlink()
    print(
        json.dumps(
            {
                "event": "archived",
                "source": str(source.relative_to(ROOT)),
                "asset": asset_name,
                "bytes": size,
                "sha256": digest,
                "pruned": prune,
            }
        ),
        flush=True,
    )


def _corpus_units(root: Path) -> list[tuple[Path, str]]:
    corpus_root = root / "build" / "scratch-synthetic"
    return [
        (path, _asset_name("corpus", path.name))
        for path in sorted(corpus_root.iterdir())
        if path.is_dir()
    ]


def _model_units(root: Path) -> list[tuple[Path, str]]:
    model_root = root / "build" / "models"
    units: list[tuple[Path, str]] = []
    for run in sorted(path for path in model_root.iterdir() if path.is_dir()):
        checkpoints = run / "checkpoints"
        if checkpoints.is_dir():
            for checkpoint in sorted(path for path in checkpoints.iterdir() if path.is_dir()):
                units.append(
                    (
                        checkpoint,
                        _asset_name("model", run.name, "checkpoint", checkpoint.name),
                    )
                )
            units.append((run, _asset_name("model", run.name, "run-root")))
        else:
            units.append((run, _asset_name("model", run.name)))
    return units


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--scope", choices=("corpora", "models", "all"), default="all")
    parser.add_argument("--prune", action="store_true")
    parser.add_argument("--match", help="archive only units whose source contains this text")
    parser.add_argument(
        "--source", type=Path, help="archive only this directory and its checkpoints"
    )
    args = parser.parse_args()

    units: list[tuple[Path, str]] = []
    if args.scope in {"corpora", "all"}:
        units.extend(_corpus_units(ROOT))
    if args.scope in {"models", "all"}:
        units.extend(_model_units(ROOT))
    if args.match:
        units = [unit for unit in units if args.match in str(unit[0])]
    if args.source:
        source_root = args.source.resolve()
        units = [unit for unit in units if unit[0].resolve().is_relative_to(source_root)]
    if not units:
        raise ValueError("no matching artifact units")

    manifest = ROOT / "artifacts" / "github" / f"{args.release_tag}.jsonl"
    staging_root = ROOT / "build" / ".github-artifact-staging"
    staging_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=staging_root) as temporary:
        staging = Path(temporary)
        for source, asset_name in units:
            _archive_upload_verify(
                source,
                asset_name=asset_name,
                repo=args.repo,
                tag=args.release_tag,
                manifest=manifest,
                prune=args.prune,
                staging=staging,
            )
    try:
        staging_root.rmdir()
    except OSError:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
