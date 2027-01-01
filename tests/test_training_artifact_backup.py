from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from scripts import archive_training_artifacts as backup
from scripts import restore_training_artifact as restore
from scripts.restore_training_artifact import validate_member


@pytest.mark.skipif(not shutil.which("zstd"), reason="zstd is required for archive recovery")
@pytest.mark.parametrize("weights_only", [False, True])
def test_verified_restore_can_skip_unused_optimizer_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    weights_only: bool,
) -> None:
    source = tmp_path / "source/epoch-0001"
    source.mkdir(parents=True)
    for name, data in [
        ("model.safetensors", b"weights"),
        ("optimizer.safetensors", b"optimizer"),
        ("state.json", b'{"epoch":1}'),
    ]:
        (source / name).write_bytes(data)
    archive = tmp_path / "checkpoint.tar.zst"
    backup._create_archive(source, archive)
    destination = tmp_path / "build/models/run/checkpoints/epoch-0001"
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "asset": archive.name,
                "source": str(destination.relative_to(tmp_path)),
                "release_tag": "backup",
                "bytes": archive.stat().st_size,
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            }
        )
        + "\n"
    )

    def download(command: list[str], **kwargs: object) -> None:
        assert command[:3] == ["gh", "release", "download"]
        shutil.copy2(archive, Path(command[command.index("--dir") + 1]) / archive.name)

    monkeypatch.setattr(restore, "ROOT", tmp_path)
    monkeypatch.setattr(restore.subprocess, "run", download)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "restore",
            "--manifest",
            str(manifest),
            "--asset",
            archive.name,
            *(["--checkpoint-weights-only"] if weights_only else []),
        ],
    )
    assert restore.main() == 0
    assert (destination / "model.safetensors").read_bytes() == b"weights"
    assert json.loads((destination / "state.json").read_text()) == {"epoch": 1}
    assert (destination / "optimizer.safetensors").exists() is not weights_only
    assert (source / "optimizer.safetensors").read_bytes() == b"optimizer"


@pytest.mark.parametrize("remote_digest", [None, "sha256:incorrect", "correct"])
def test_prune_requires_remote_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, remote_digest: str | None
) -> None:
    source = tmp_path / "run"
    source.mkdir()
    (source / "weights").write_bytes(b"valuable weights")
    stage = tmp_path / "staging"
    stage.mkdir()
    manifest = tmp_path / "manifest.jsonl"
    payload = b"archive bytes"
    digest = hashlib.sha256(payload).hexdigest()
    monkeypatch.setattr(backup, "ROOT", tmp_path)
    monkeypatch.setattr(
        backup, "_create_archive", lambda source, archive: archive.write_bytes(payload)
    )
    monkeypatch.setattr(backup, "_upload", lambda *args: None)
    monkeypatch.setattr(
        backup,
        "_remote_asset",
        lambda *args: {
            "size": len(payload),
            "digest": f"sha256:{digest}" if remote_digest == "correct" else remote_digest,
        },
    )

    def archive() -> None:
        backup._archive_upload_verify(
            source,
            asset_name="run.tar.zst",
            repo="owner/repo",
            tag="backup",
            manifest=manifest,
            prune=True,
            staging=stage,
        )

    if remote_digest == "correct":
        archive()
        assert not source.exists()
        assert json.loads(manifest.read_text())["sha256"] == digest
    else:
        with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
            archive()
        assert (source / "weights").read_bytes() == b"valuable weights"
        assert not manifest.exists()


@pytest.mark.parametrize(
    "name,kind",
    [
        ("../file", tarfile.REGTYPE),
        ("/epoch/file", tarfile.REGTYPE),
        ("epoch/../../file", tarfile.REGTYPE),
        ("other/file", tarfile.REGTYPE),
        ("epoch/link", tarfile.SYMTYPE),
        ("epoch/link", tarfile.LNKTYPE),
    ],
)
def test_restore_rejects_escaping_paths_and_links(name: str, kind: bytes) -> None:
    member = tarfile.TarInfo(name)
    member.type = kind
    with pytest.raises(ValueError, match="unsafe archive member"):
        validate_member(member, "epoch")


@pytest.mark.parametrize("name", ["epoch/weights", "._epoch"])
def test_restore_accepts_regular_files_and_macos_root_metadata(name: str) -> None:
    validate_member(tarfile.TarInfo(name), "epoch")


def test_exact_source_filter_does_not_prune_similarly_named_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chosen = tmp_path / "build/models/run"
    checkpoint = chosen / "checkpoints/epoch-0001"
    checkpoint.mkdir(parents=True)
    sibling = tmp_path / "build/models/run-other"
    sibling.mkdir()
    archived = []
    monkeypatch.setattr(backup, "ROOT", tmp_path)
    monkeypatch.setattr(
        backup, "_archive_upload_verify", lambda source, **kwargs: archived.append(source)
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "backup",
            "--repo",
            "owner/repo",
            "--release-tag",
            "tag",
            "--scope",
            "models",
            "--source",
            str(chosen),
            "--prune",
        ],
    )
    assert backup.main() == 0
    assert archived == [checkpoint, chosen]
    assert sibling.is_dir()


@pytest.mark.skipif(not shutil.which("zstd"), reason="zstd is required for archive recovery")
def test_long_window_archive_round_trips_regular_files(tmp_path: Path) -> None:
    source = tmp_path / "run"
    source.mkdir()
    payload = bytes(range(256)) * 100
    (source / "weights").write_bytes(payload)
    archive = tmp_path / "run.tar.zst"
    backup._create_archive(source, archive)
    with subprocess.Popen(
        ["zstd", "-M512MB", "-dc", str(archive)], stdout=subprocess.PIPE
    ) as process:
        assert process.stdout is not None
        with tarfile.open(fileobj=process.stdout, mode="r|") as tar:
            for member in tar:
                validate_member(member, "run")
                if member.name == "run/weights":
                    stream = tar.extractfile(member)
                    assert stream is not None and stream.read() == payload
                    break
            else:
                pytest.fail("weights were missing from the archive")
        process.stdout.close()
        assert process.wait() == 0


def test_multipart_retry_reuses_verified_parts_and_restores_exact_bytes(
    tmp_path: Path, monkeypatch
) -> None:
    source = tmp_path / "run"
    source.mkdir()
    (source / "weights").write_bytes(b"precious")
    stage = tmp_path / "stage"
    stage.mkdir()
    manifest = tmp_path / "manifest.jsonl"
    payload = b"complete compressed archive payload"
    remote, calls = {}, []
    fail = [True]
    monkeypatch.setattr(backup, "ROOT", tmp_path)
    monkeypatch.setattr(backup, "MULTIPART_THRESHOLD", 4)
    monkeypatch.setattr(backup, "PART_BYTES", 8)
    monkeypatch.setattr(
        backup, "_create_archive", lambda source, archive: archive.write_bytes(payload)
    )

    def upload(repo, tag, path):
        calls.append(path.name)
        if path.name.endswith("part-00002") and fail[0]:
            fail[0] = False
            raise RuntimeError("interrupted upload")
        remote[path.name] = path.read_bytes()

    def inspect(repo, tag, name):
        if name not in remote:
            raise RuntimeError("missing asset")
        data = remote[name]
        return {"size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}

    monkeypatch.setattr(backup, "_upload", upload)
    monkeypatch.setattr(backup, "_remote_asset", inspect)

    def archive():
        backup._archive_upload_verify(
            source,
            asset_name="run.tar.zst",
            repo="owner/repo",
            tag="backup",
            manifest=manifest,
            prune=True,
            staging=stage,
        )

    with pytest.raises(RuntimeError, match="interrupted"):
        archive()
    assert source.exists() and not manifest.exists()
    archive()
    row = json.loads(manifest.read_text())
    assert not source.exists() and row["format"] == "tar.zst.parts/v1"
    assert len(row["parts"]) == 5
    assert sum(name.endswith("part-00001") for name in calls) == 1
    assert calls[-1].endswith(".parts.json")

    def download(command, **kwargs):
        name = command[command.index("--pattern") + 1]
        (Path(command[command.index("--dir") + 1]) / name).write_bytes(remote[name])

    monkeypatch.setattr(restore.subprocess, "run", download)
    work = tmp_path / "restore"
    work.mkdir()
    recovered, digest = restore.download_archive(row, work, "owner/repo")
    assert recovered.read_bytes() == payload
    assert digest == hashlib.sha256(payload).hexdigest()
    assert not list(work.glob("*.part-*"))
    # A corrupt part cannot be accepted even though the descriptor is intact.
    remote[row["parts"][1]["asset"]] = b"corrupt"
    other = tmp_path / "corrupt"
    other.mkdir()
    with pytest.raises(ValueError, match="verification"):
        restore.download_archive(row, other, "owner/repo")


def test_upload_timeout_is_retried_with_a_bounded_wait(tmp_path: Path, monkeypatch) -> None:
    calls, waits = [], []

    def run(*args, **kwargs):
        calls.append(kwargs.get("timeout"))
        if len(calls) == 1:
            raise subprocess.TimeoutExpired("gh", 600)

    monkeypatch.setattr(backup, "_run", run)
    monkeypatch.setattr(backup.time, "sleep", waits.append)
    backup._upload("owner/repo", "tag", tmp_path / "archive", attempts=2)
    assert calls == [600, 600] and waits == [5]
