from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
from scripts import run_scratch_training_cycle as cycle


def test_cycle_lock_waits_for_release_and_times_out_without_work(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "cycle.lock"
    with path.open("w") as owner, path.open("w") as waiting:
        cycle.acquire_cycle_lock(owner)
        with pytest.raises(TimeoutError, match="local files retained"):
            cycle.acquire_cycle_lock(waiting)
        waits = []

        def release_owner(seconds: float) -> None:
            waits.append(seconds)
            cycle.fcntl.flock(owner, cycle.fcntl.LOCK_UN)

        monkeypatch.setattr(cycle.time, "sleep", release_owner)
        cycle.acquire_cycle_lock(waiting, timeout_seconds=60)
        assert waits == [30]
        with pytest.raises(TimeoutError):
            cycle.acquire_cycle_lock(owner)


def test_incomplete_run_is_never_archived(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = tmp_path / "build/models/run"
    output.mkdir(parents=True)
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"output_directory": "build/models/run"}))
    (output / "training.jsonl").write_text('{"event":"epoch"}\n')
    commands = []
    monkeypatch.setattr(cycle, "ROOT", tmp_path)
    monkeypatch.setattr(cycle, "run", lambda command, **kwargs: commands.append(command))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cycle",
            "--config",
            str(config),
            "--completed-run",
            "--release-tag",
            "backup",
        ],
    )
    with pytest.raises(ValueError, match="only completed training runs"):
        cycle.main()
    assert commands == [
        ["gh", "release", "view", "backup", "--repo", "shreynath/YaraDec", "--json", "tagName"]
    ]


def test_changed_configuration_blocks_finalization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "build/models/run"
    output.mkdir(parents=True)
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"output_directory": "build/models/run"}))
    (output / "training.jsonl").write_text('{"event":"complete"}\n')
    (output / "run.json").write_text(
        json.dumps(
            {
                "config_sha256": hashlib.sha256(b"previous configuration").hexdigest(),
            }
        )
    )
    commands = []
    monkeypatch.setattr(cycle, "ROOT", tmp_path)
    monkeypatch.setattr(cycle, "run", lambda command, **kwargs: commands.append(command))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cycle",
            "--config",
            str(config),
            "--completed-run",
            "--release-tag",
            "backup",
        ],
    )
    with pytest.raises(ValueError, match="configuration changed"):
        cycle.main()
    assert len(commands) == 1


def test_missing_pending_archive_blocks_follow_on_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "build/models/run"
    output.mkdir(parents=True)
    manifest = tmp_path / "artifacts/github/backup.jsonl"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        json.dumps(
            {
                "source": "build/models/run/checkpoints/epoch-0001",
                "asset": "checkpoint.tar.zst",
                "bytes": 123,
                "sha256": "expected",
            }
        )
        + "\n"
    )
    monkeypatch.setattr(cycle, "ROOT", tmp_path)
    monkeypatch.setattr(cycle.subprocess, "check_output", lambda *args, **kwargs: b'{"assets": []}')
    with pytest.raises(ValueError, match="failed remote verification"):
        cycle.wait_for_archived_checkpoints(output, ["epoch-0001"], "owner/repo", "backup")


def test_pending_uploads_are_checked_before_reading_or_archiving_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"output_directory": "build/models/run"}))
    commands = []
    monkeypatch.setattr(cycle, "ROOT", tmp_path)
    monkeypatch.setattr(cycle, "run", lambda command, **kwargs: commands.append(command))

    def pending(*args: object) -> None:
        raise ValueError("pending upload sentinel")

    monkeypatch.setattr(cycle, "wait_for_archived_checkpoints", pending)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cycle",
            "--config",
            str(config),
            "--completed-run",
            "--release-tag",
            "backup",
            "--wait-for-archived-checkpoints",
            "epoch-0001",
        ],
    )
    with pytest.raises(ValueError, match="pending upload sentinel"):
        cycle.main()
    assert len(commands) == 1 and commands[0][0] == "gh"
