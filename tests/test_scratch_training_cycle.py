from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
from scripts import run_scratch_training_cycle as cycle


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
