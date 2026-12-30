from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
from scripts import run_scratch_training_cycle as cycle


def test_weights_only_restore_reserves_space_for_new_optimizer_state(tmp_path: Path) -> None:
    with (tmp_path / "model.safetensors").open("wb") as stream:
        stream.truncate(4 * 1024**2)
    (tmp_path / "state.json").write_text('{"epoch": 24}')
    assert cycle.checkpoint_storage_estimate(tmp_path) >= 12 * 1024**2
    with (tmp_path / "optimizer.safetensors").open("wb") as stream:
        stream.truncate(24 * 1024**2)
    assert cycle.checkpoint_storage_estimate(tmp_path) >= 28 * 1024**2


def test_verified_selection_protects_regressions_and_prefers_actual_recovery() -> None:
    candidates = [
        {"epoch": 1, "structural_accepted": 90, "regression_accepted": 610, "validation_loss": 0.1},
        {"epoch": 2, "structural_accepted": 35, "regression_accepted": 615, "validation_loss": 0.3},
        {"epoch": 3, "structural_accepted": 40, "regression_accepted": 615, "validation_loss": 0.5},
    ]
    assert cycle.select_verified_candidate(candidates, 615)["epoch"] == 3
    assert cycle.select_verified_candidate(candidates[:2], 616)["epoch"] == 2
    with pytest.raises(ValueError, match="no verified"):
        cycle.select_verified_candidate([], 615)


def test_selection_keeps_previously_recovered_validation_cases() -> None:
    candidates = [
        {
            "epoch": 1,
            "structural_accepted": 50,
            "regression_accepted": 615,
            "validation_loss": 0.2,
            "lost_validation_count": 1,
        },
        {
            "epoch": 2,
            "structural_accepted": 38,
            "regression_accepted": 615,
            "validation_loss": 0.4,
            "lost_validation_count": 0,
        },
    ]
    assert cycle.select_verified_candidate(candidates, 615)["epoch"] == 2
    # If none preserves the baseline, selection remains a research result and
    # prefers fewer losses at the same regression score.
    candidates[1]["lost_validation_count"] = 2
    assert cycle.select_verified_candidate(candidates, 615)["epoch"] == 1


def test_selection_rejects_test_results_and_mismatched_evidence(tmp_path: Path) -> None:
    config, weights, dataset = [tmp_path / name for name in ("config", "weights", "dataset")]
    for path in (config, weights, dataset):
        path.write_bytes(path.name.encode())
    report = {
        "schema": "yaradec.scratch-checkpoint-probe/v1",
        "complete": True,
        "source_exposed_to_inference": False,
        "validation_only": True,
        "beam_width": 8,
        "config_sha256": cycle.sha256(config),
        "weights_sha256": cycle.sha256(weights),
        "dataset_sha256": cycle.sha256(dataset),
        "evaluation_spec_sha256": None,
        "validation": {"total": 96, "accepted": 22},
    }
    assert cycle.verified_validation_count(report, config, weights, dataset, None) == 22
    for change in [
        {"test": {"total": 96}},
        {"weights_sha256": "wrong"},
        {"validation_only": False},
        {"validation": {"total": 0, "accepted": 0}},
        {"beam_width": 1},
    ]:
        with pytest.raises(ValueError, match="invalid or mismatched"):
            cycle.verified_validation_count({**report, **change}, config, weights, dataset, None)


def test_completed_cycle_selects_verified_candidate_before_final_audits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = tmp_path / "build/models/run"
    dataset = tmp_path / "dataset.jsonl"
    dataset.write_text('{"split":"valid"}\n')
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"output_directory": "build/models/run", "dataset": str(dataset)}))
    spec = tmp_path / "regression.json"
    spec.write_text(
        json.dumps(
            {
                "schema": "yaradec.scratch-evaluation/v1",
                "name": "regression",
                "dataset": str(dataset),
                "compiled_directory": str(tmp_path),
            }
        )
    )
    for epoch in (1, 2):
        checkpoint = output / "checkpoints" / f"epoch-{epoch:04d}"
        checkpoint.mkdir(parents=True)
        (checkpoint / "model.safetensors").write_bytes(str(epoch).encode())
    (output / "run.json").write_text(json.dumps({"config_sha256": cycle.sha256(config)}))
    events = [
        {
            "event": "epoch",
            "epoch": 1,
            "generation_validation": {"exact": 90},
            "validation_loss": 0.1,
        },
        {
            "event": "epoch",
            "epoch": 2,
            "generation_validation": {"exact": 1},
            "validation_loss": 0.5,
        },
        {"event": "complete"},
    ]
    (output / "training.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    commands = []

    def fake_run(command: list[str], **kwargs: object) -> None:
        commands.append(command)
        if "scripts/audit_scratch_checkpoint.py" not in command:
            return
        path = Path(command[command.index("--output") + 1])
        checkpoint = Path(command[command.index("--checkpoint") + 1])
        epoch = int(checkpoint.name.removeprefix("epoch-"))
        regression = "--evaluation-spec" in command
        validation_only = "--validation-only" in command
        accepted = (614 if epoch == 1 else 615) if regression else (90 if epoch == 1 else 30)
        report = {
            "schema": "yaradec.scratch-checkpoint-probe/v1",
            "complete": True,
            "source_exposed_to_inference": False,
            "validation_only": validation_only,
            "beam_width": 8,
            "config_sha256": cycle.sha256(config),
            "weights_sha256": cycle.sha256(checkpoint / "model.safetensors"),
            "dataset_sha256": cycle.sha256(dataset),
            "evaluation_spec_sha256": cycle.sha256(spec) if regression else None,
            "validation": {"total": 615 if regression else 96, "accepted": accepted},
        }
        path.write_text(json.dumps(report))
        path.with_suffix(".events.jsonl").write_text('{"event":"complete"}\n')

    monkeypatch.setattr(cycle, "ROOT", tmp_path)
    monkeypatch.setattr(cycle, "run", fake_run)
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
            "--selection-regression-spec",
            str(spec),
            "--minimum-regression-validation",
            "615",
            "--evaluation-spec",
            str(spec),
        ],
    )
    assert cycle.main() == 0
    selection = json.loads(
        (tmp_path / "artifacts/training/run/checkpoint-selection.json").read_text()
    )
    assert selection["selected_epoch"] == 2 and selection["regression_floor_met"]
    assert selection["test_used_for_selection"] is False
    audits = [c for c in commands if "scripts/audit_scratch_checkpoint.py" in c]
    assert len(audits) == 6
    assert all("--validation-only" in c for c in audits[:4])
    assert all(c[c.index("--checkpoint") + 1].endswith("epoch-0002") for c in audits[4:])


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
