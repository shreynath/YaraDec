"""Restore one manifest-listed backup, or test recovery without retaining files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "artifacts/github/local-training-artifacts-2026-12-27.jsonl"


def download_verified(row: dict, work: Path, repo: str, tag: str) -> Path:
    name = row["asset"]
    if Path(name).name != name:
        raise ValueError("asset must be a filename")
    subprocess.run(
        ["gh", "release", "download", tag, "--repo", repo, "--pattern", name, "--dir", str(work)],
        check=True,
    )
    path = work / name
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if path.stat().st_size != row["bytes"] or digest != row["sha256"]:
        raise ValueError("downloaded archive failed size/SHA-256 verification")
    return path


def download_archive(row: dict, work: Path, repo: str) -> tuple[Path, str]:
    downloaded = download_verified(row, work, repo, row["release_tag"])
    if "format" not in row:
        return downloaded, row["sha256"]
    if row["format"] != "tar.zst.parts/v1":
        raise ValueError("unsupported multipart archive format")
    descriptor = json.loads(downloaded.read_text())
    keys = ("format", "archive_name", "archive_bytes", "archive_sha256", "parts")
    if any(descriptor.get(k) != row.get(k) for k in keys):
        raise ValueError("multipart descriptor does not match backup receipt")
    name, digest, parts = row["archive_name"], row["archive_sha256"], row["parts"]
    if (
        re.fullmatch(r"[A-Za-z0-9_.-]+\.tar\.zst", name) is None
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        or not isinstance(parts, list)
        or not parts
    ):
        raise ValueError("invalid multipart archive descriptor")
    for index, part in enumerate(parts, 1):
        if (
            part.get("asset") != f"{name}.{digest[:12]}.part-{index:05d}"
            or type(part.get("bytes")) is not int
            or part["bytes"] <= 0
        ):
            raise ValueError("invalid multipart archive part")
    if sum(part["bytes"] for part in parts) != row["archive_bytes"]:
        raise ValueError("multipart size does not match archive")
    archive = work / name
    with archive.open("wb") as output:
        for part in parts:
            path = download_verified(part, work, repo, row["release_tag"])
            with path.open("rb") as source:
                shutil.copyfileobj(source, output, length=1024**2)
            path.unlink()
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("reassembled archive failed SHA-256 verification")
    return archive, digest


def validate_member(member: tarfile.TarInfo, expected_root: str) -> None:
    path = PurePosixPath(member.name)
    # macOS bsdtar includes a sibling AppleDouble metadata file for the root.
    if member.name == f"._{expected_root}" and member.isfile():
        return
    if (
        path.is_absolute()
        or ".." in path.parts
        or not path.parts
        or path.parts[0] != expected_root
        or not (member.isfile() or member.isdir())
    ):
        raise ValueError(f"unsafe archive member: {member.name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--repo", default="shreynath/YaraDec")
    parser.add_argument("--asset", required=True)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--checkpoint-weights-only", action="store_true")
    args = parser.parse_args()
    matches = [
        row
        for line in args.manifest.read_text().splitlines()
        if (row := json.loads(line))["asset"] == args.asset
    ]
    if len(matches) != 1:
        raise ValueError("asset must have exactly one manifest entry")
    row = matches[0]
    if Path(args.asset).name != args.asset:
        raise ValueError("asset must be a filename")
    destination = (ROOT / row["source"]).resolve()
    allowed = [ROOT / "build/models", ROOT / "build/scratch-synthetic"]
    if not any(destination.is_relative_to(base) and destination != base for base in allowed):
        raise ValueError("manifest destination is outside the artifact roots")
    if destination.exists() and not args.verify_only:
        raise FileExistsError(f"refusing to overwrite {destination}")
    if args.checkpoint_weights_only and not (
        destination.is_relative_to(ROOT / "build/models")
        and destination.parent.name == "checkpoints"
        and re.fullmatch(r"epoch-\d+", destination.name)
    ):
        raise ValueError("weights-only restoration requires a model checkpoint archive")
    # Keep extraction on the destination filesystem so final rename is atomic.
    staging = ROOT / "build/.artifact-restore"
    staging.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(dir=staging) as temporary:
            work = Path(temporary)
            archive, digest = download_archive(row, work, args.repo)
            extracted = work / "extracted"
            extracted.mkdir()
            files = 0
            with subprocess.Popen(
                ["zstd", "-M512MB", "-dc", str(archive)], stdout=subprocess.PIPE
            ) as process:
                assert process.stdout is not None
                try:
                    with tarfile.open(fileobj=process.stdout, mode="r|") as tar:
                        for member in tar:
                            validate_member(member, destination.name)
                            if args.checkpoint_weights_only and PurePosixPath(member.name) not in {
                                PurePosixPath(destination.name) / "model.safetensors",
                                PurePosixPath(destination.name) / "state.json",
                            }:
                                continue
                            tar.extract(member, extracted, filter="data")
                            files += member.isfile()
                finally:
                    process.stdout.close()
                if process.wait() != 0:
                    raise ValueError("archive decompression failed")
            restored = extracted / destination.name
            if not restored.is_dir():
                raise ValueError("archive does not contain the expected directory")
            if args.checkpoint_weights_only and not all(
                (restored / name).is_file() for name in ("model.safetensors", "state.json")
            ):
                raise ValueError("checkpoint archive lacks weights or state")
            if not args.verify_only:
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.exists():
                    raise FileExistsError(f"refusing to overwrite {destination}")
                restored.rename(destination)
            print(
                json.dumps(
                    {
                        "asset": args.asset,
                        "sha256": digest,
                        "files": files,
                        "verified": True,
                        "restored": not args.verify_only,
                        "destination": str(destination),
                        "checkpoint_weights_only": args.checkpoint_weights_only,
                    }
                )
            )
    finally:
        try:
            staging.rmdir()
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
