"""Compare completed recovery audits without replacing the verified baseline."""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path

SCOPES = {
    "structural": "epoch-*-beam8-audit.json",
    "composition": "composition-probe.json",
    "regression": "base-regression-audit.json",
}


def read_audit(path: Path) -> dict:
    report = json.loads(path.read_text())
    journal = path.with_suffix(".events.jsonl")
    events = [json.loads(line) for line in journal.read_text().splitlines() if line]
    if not (
        report.get("schema")
        in {"yaradec.scratch-checkpoint-audit/v1", "yaradec.scratch-checkpoint-probe/v1"}
        and report.get("complete") is True
        and report.get("source_exposed_to_inference") is False
        and report.get("beam_width") == 8
        and type(report.get("checkpoint_epoch")) is int
        and report["checkpoint_epoch"] >= 0
        and len(events) >= 3
        and events[0].get("event") == "start"
        and events[-1].get("event") == "complete"
        and all(
            events[0].get(key) == report.get(key)
            for key in ("dataset_sha256", "config_sha256", "weights_sha256")
        )
    ):
        raise ValueError(f"incomplete or mismatched recovery audit: {path}")
    cases = {}
    for event in events:
        if event.get("event") != "case":
            continue
        key = (event["split"], event["identifier"])
        if key in cases or type(event.get("accepted")) is not bool:
            raise ValueError(f"invalid or duplicate recovery case: {path}")
        cases[key] = event
    expected_splits = {s for s in ("validation", "test") if s in report}
    if not expected_splits or {key[0] for key in cases} != expected_splits:
        raise ValueError(f"audit split coverage mismatch: {path}")
    for split in expected_splits:
        selected = [event for key, event in cases.items() if key[0] == split]
        metrics = report[split]
        if not (
            type(metrics.get("total")) is int
            and type(metrics.get("accepted")) is int
            and len(selected) == metrics.get("total", 0) > 0
            and sum(e["accepted"] for e in selected) == metrics.get("accepted")
            and events[0].get("expected_counts", {}).get(split) == len(selected)
        ):
            raise ValueError(f"audit case counts do not match report: {path}")
    return {
        "report": report,
        "cases": cases,
        "report_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "journal_sha256": hashlib.sha256(journal.read_bytes()).hexdigest(),
    }


def read_run(directory: Path) -> dict:
    result = {}
    for scope, pattern in SCOPES.items():
        paths = list(directory.glob(pattern))
        if len(paths) != 1:
            raise ValueError(f"expected one complete {scope} audit in {directory}")
        result[scope] = read_audit(paths[0])
    identities = {
        (
            value["report"]["config_sha256"],
            value["report"]["weights_sha256"],
            value["report"]["checkpoint_epoch"],
        )
        for value in result.values()
    }
    if len(identities) != 1:
        raise ValueError("audits do not describe the same checkpoint")
    return result


def validation_preservation(baseline: dict, candidate: dict) -> dict:
    """Check only validation identifiers, excluding inspected test outcomes from selection."""
    if any(
        baseline["report"].get(key) != candidate["report"].get(key)
        for key in ("dataset_sha256", "evaluation_spec_sha256")
    ):
        raise ValueError("validation benchmark changed; preservation is not comparable")
    old = {key: value for key, value in baseline["cases"].items() if key[0] == "validation"}
    new = {key: value for key, value in candidate["cases"].items() if key[0] == "validation"}
    if not old or old.keys() != new.keys():
        raise ValueError("validation case coverage changed")
    lost = [
        {"split": key[0], "identifier": key[1], "structure": value["structure"]}
        for key, value in sorted(old.items())
        if value["accepted"] and not new[key]["accepted"]
    ]
    return {
        "baseline_accepted": sum(value["accepted"] for value in old.values()),
        "lost": lost,
        "baseline_report_sha256": baseline["report_sha256"],
        "baseline_journal_sha256": baseline["journal_sha256"],
        "candidate_report_sha256": candidate["report_sha256"],
        "candidate_journal_sha256": candidate["journal_sha256"],
    }


def validation_preservation_union(baselines: list[dict], candidate: dict) -> dict:
    if not baselines:
        raise ValueError("at least one preservation baseline is required")
    reports = [validation_preservation(baseline, candidate) for baseline in baselines]
    lost = {
        (case["split"], case["identifier"]): case for report in reports for case in report["lost"]
    }
    return {"lost": [lost[key] for key in sorted(lost)], "baselines": reports}


def compare_runs(baseline: dict, candidate: dict) -> dict:
    scopes = {}
    for scope in SCOPES:
        old, new = baseline[scope], candidate[scope]
        if (
            old["report"].get("dataset_sha256") != new["report"].get("dataset_sha256")
            or old["report"].get("evaluation_spec_sha256")
            != new["report"].get("evaluation_spec_sha256")
            or old["cases"].keys() != new["cases"].keys()
        ):
            raise ValueError(f"benchmark changed for {scope}; recovery scores are not comparable")
        old_ok = {key for key, value in old["cases"].items() if value["accepted"]}
        new_ok = {key for key, value in new["cases"].items() if value["accepted"]}

        def details(keys: set) -> list[dict]:
            return [
                {"split": key[0], "identifier": key[1], "structure": new["cases"][key]["structure"]}
                for key in sorted(keys)
            ]

        scopes[scope] = {
            "total": len(new["cases"]),
            "baseline_accepted": len(old_ok),
            "candidate_accepted": len(new_ok),
            "lost": details(old_ok - new_ok),
            "gained": details(new_ok - old_ok),
            "baseline_report_sha256": old["report_sha256"],
            "candidate_report_sha256": new["report_sha256"],
            "baseline_journal_sha256": old["journal_sha256"],
            "candidate_journal_sha256": new["journal_sha256"],
        }
    preserves = all(not scope["lost"] for scope in scopes.values())
    clean = scopes["regression"]["candidate_accepted"] == scopes["regression"]["total"]
    gains = sum(len(scopes[name]["gained"]) for name in ("structural", "composition"))
    return {
        "schema": "yaradec.case-preservation-comparison/v1",
        "preserves_all_previously_verified_cases": preserves,
        "older_regression_suite_clean": clean,
        "new_composition_recoveries": gains,
        "eligible_for_research_promotion": preserves and clean and gains > 0,
        "deployment_qualified": False,
        "baseline_replaced": False,
        "scopes": scopes,
    }


def review_ready(directory: Path) -> bool:
    if not (directory / "checkpoint-selection.json").is_file():
        return False
    try:
        json.loads((directory / "checkpoint-selection.json").read_text())
    except (OSError, json.JSONDecodeError):
        return False
    for pattern in SCOPES.values():
        paths = list(directory.glob(pattern))
        if len(paths) != 1 or not paths[0].with_suffix(".events.jsonl").is_file():
            return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--wait-up-to-seconds", type=float, default=0)
    args = parser.parse_args()
    baseline = read_run(args.baseline)
    deadline = time.monotonic() + args.wait_up_to_seconds
    while not review_ready(args.candidate):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("completed candidate audits are not available; baseline retained")
        time.sleep(min(30, remaining))
    selection = json.loads((args.candidate / "checkpoint-selection.json").read_text())
    if selection.get("test_used_for_selection") is not False:
        raise ValueError("candidate selection did not exclude test results")
    candidate = read_run(args.candidate)
    if candidate["structural"]["report"]["checkpoint_epoch"] != selection.get("selected_epoch"):
        raise ValueError("candidate audits do not match the selected checkpoint")
    result = compare_runs(baseline, candidate)
    result.update(
        baseline=str(args.baseline),
        candidate=str(args.candidate),
        selected_epoch=selection["selected_epoch"],
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists():
        if json.loads(args.output.read_text()) != result:
            raise FileExistsError("existing comparison does not match the verified audits")
    else:
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "scopes"}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
