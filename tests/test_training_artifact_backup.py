from __future__ import annotations

import hashlib
import json
import sys
import tarfile
from pathlib import Path

import pytest
from scripts import archive_training_artifacts as backup
from scripts.restore_training_artifact import validate_member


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
    monkeypatch.setattr(backup, "_run", lambda *args: Path(args[3]).write_bytes(payload))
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
