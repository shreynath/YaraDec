from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from scripts import compare_scratch_runs
from scripts.compare_scratch_runs import (
    SCOPES,
    compare_runs,
    read_audit,
    read_run,
    validation_preservation,
    validation_preservation_union,
)


def audit(path: Path, successes: set[str]) -> None:
    report = {
        "schema": "yaradec.scratch-checkpoint-audit/v1",
        "complete": True,
        "source_exposed_to_inference": False,
        "beam_width": 8,
        "checkpoint_epoch": 1,
        "dataset_sha256": "dataset",
        "config_sha256": "config",
        "weights_sha256": "weights",
        "validation": {"total": 2, "accepted": len(successes)},
    }
    events = [
        {
            "event": "start",
            "expected_counts": {"validation": 2},
            **{key: report[key] for key in ("dataset_sha256", "config_sha256", "weights_sha256")},
        }
    ]
    events.extend(
        {
            "event": "case",
            "split": "validation",
            "identifier": name,
            "structure": "fixture",
            "accepted": name in successes,
        }
        for name in ("A", "B")
    )
    events.append({"event": "complete"})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report))
    path.with_suffix(".events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))


@pytest.mark.parametrize(
    "candidate_ok,eligible", [({"B"}, False), ({"A", "B"}, True), ({"A"}, False)]
)
def test_promotion_checks_individual_cases_not_only_totals(
    tmp_path: Path,
    candidate_ok: set[str],
    eligible: bool,
) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    for scope, pattern in SCOPES.items():
        name = pattern.replace("*", "0001")
        audit(old / name, {"A", "B"} if scope == "regression" else {"A"})
        audit(new / name, {"A", "B"} if scope == "regression" else candidate_ok)
    result = compare_runs(read_run(old), read_run(new))
    assert result["eligible_for_research_promotion"] is eligible
    assert result["baseline_replaced"] is False
    assert result["deployment_qualified"] is False
    if candidate_ok == {"B"}:
        assert result["scopes"]["structural"]["lost"][0]["identifier"] == "A"


def test_incomplete_or_duplicate_journals_cannot_attest_preservation(tmp_path: Path) -> None:
    path = tmp_path / "audit.json"
    audit(path, {"A", "B"})
    journal = path.with_suffix(".events.jsonl")
    lines = journal.read_text().splitlines()
    journal.write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(ValueError, match="incomplete"):
        read_audit(path)
    journal.write_text("\n".join(lines[:2] + [lines[1]] + lines[2:]) + "\n")
    with pytest.raises(ValueError, match="duplicate"):
        read_audit(path)


def test_validation_preservation_excludes_test_and_checks_benchmark(tmp_path: Path) -> None:
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    audit(old, {"A"})
    audit(new, {"B"})
    baseline, candidate = read_audit(old), read_audit(new)
    baseline["cases"][("test", "unselected")] = {"accepted": True}
    result = validation_preservation(baseline, candidate)
    assert result["baseline_accepted"] == 1
    assert [v["identifier"] for v in result["lost"]] == ["A"]
    candidate["report"]["dataset_sha256"] = "changed"
    with pytest.raises(ValueError, match="benchmark changed"):
        validation_preservation(baseline, candidate)


def test_completed_comparison_can_be_verified_on_backup_retry(tmp_path: Path, monkeypatch) -> None:
    old, new = tmp_path / "old", tmp_path / "new"
    for pattern in SCOPES.values():
        name = pattern.replace("*", "0001")
        audit(old / name, {"A"})
        audit(new / name, {"A", "B"})
    (new / "checkpoint-selection.json").write_text(
        json.dumps({"test_used_for_selection": False, "selected_epoch": 1})
    )
    output = new / "baseline-comparison.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "compare",
            "--baseline",
            str(old),
            "--candidate",
            str(new),
            "--output",
            str(output),
        ],
    )
    assert compare_scratch_runs.main() == 0
    saved = output.read_bytes()
    assert compare_scratch_runs.main() == 0
    assert output.read_bytes() == saved
    output.write_text("{}")
    with pytest.raises(FileExistsError, match="does not match"):
        compare_scratch_runs.main()


def test_union_preserves_successes_from_both_baselines_without_double_counting(
    tmp_path: Path,
) -> None:
    first, second, candidate = [tmp_path / name for name in ("first", "second", "candidate")]
    audit(first, {"A"})
    audit(second, {"A", "B"})
    audit(candidate, {"B"})
    result = validation_preservation_union(
        [read_audit(first), read_audit(second)], read_audit(candidate)
    )
    assert [case["identifier"] for case in result["lost"]] == ["A"]
    assert len(result["baselines"]) == 2
    audit(candidate, {"A"})
    result = validation_preservation_union(
        [read_audit(first), read_audit(second)], read_audit(candidate)
    )
    assert [case["identifier"] for case in result["lost"]] == ["B"]
