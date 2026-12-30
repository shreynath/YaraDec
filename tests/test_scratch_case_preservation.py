from __future__ import annotations

import json
from pathlib import Path

import pytest
from scripts.compare_scratch_runs import SCOPES, compare_runs, read_audit, read_run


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
