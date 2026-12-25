"""Validate and aggregate genuine external-pilot task records."""

from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from typing import Any

TASKS = (
    "submit_artifact",
    "retrieve_source",
    "inspect_verification",
    "export_bundle",
    "identify_unsupported",
    "submit_batch",
    "delete_data",
)


def validate(record: object) -> dict[str, Any]:
    if not isinstance(record, dict) or record.get("schema") != "yaradec.pilot-session/v1":
        raise ValueError("invalid pilot session schema")
    if record.get("external_participant") is not True:
        raise ValueError("internal simulations are not external pilot sessions")
    if record.get("authorization_confirmed") is not True:
        raise ValueError("participant authorization is required")
    participant = record.get("participant_id")
    if not isinstance(participant, str) or not participant.strip():
        raise ValueError("pseudonymous participant_id is required")
    if record.get("provenance_classes") is None or not set(record["provenance_classes"]) <= {
        "A",
        "B",
    }:
        raise ValueError("external pilot artifacts must declare Class A or B provenance")
    try:
        datetime.fromisoformat(record["started_at"])
        datetime.fromisoformat(record["completed_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("pilot timestamps must be ISO 8601") from exc
    tasks = record.get("tasks")
    if not isinstance(tasks, list):
        raise ValueError("tasks must be a list")
    by_name = {item.get("task"): item for item in tasks if isinstance(item, dict)}
    if set(by_name) != set(TASKS):
        raise ValueError("pilot session must record every required task")
    for name in TASKS:
        item = by_name[name]
        if item.get("status") not in {"completed", "failed", "not-applicable"}:
            raise ValueError("invalid task status")
        seconds = item.get("seconds")
        if not isinstance(seconds, (int, float)) or seconds < 0:
            raise ValueError("task duration must be nonnegative")
    return record


def aggregate(records: list[dict[str, Any]]) -> dict[str, Any]:
    task_rows = [item for record in records for item in record["tasks"]]
    completed = sum(item["status"] == "completed" for item in task_rows)
    applicable = sum(item["status"] != "not-applicable" for item in task_rows)
    return {
        "schema": "yaradec.external-pilot-report/v1",
        "participants": len({record["participant_id"] for record in records}),
        "sessions": len(records),
        "actual_external_participation": bool(records),
        "pilot_completed": len({record["participant_id"] for record in records}) >= 3,
        "task_attempts": applicable,
        "task_completions": completed,
        "task_completion_rate": completed / applicable if applicable else None,
        "task_seconds": {
            name: [
                item["seconds"]
                for record in records
                for item in record["tasks"]
                if item["task"] == name
            ]
            for name in TASKS
        },
        "unexpected_failures": sum(
            len(record.get("unexpected_failures", [])) for record in records
        ),
        "incorrect_results": sum(len(record.get("incorrect_results", [])) for record in records),
        "documentation_issues": sum(
            len(record.get("documentation_issues", [])) for record in records
        ),
        "operational_incidents": sum(
            len(record.get("operational_incidents", [])) for record in records
        ),
        "support_interventions": sum(
            int(record.get("support_interventions", 0)) for record in records
        ),
        "readiness_effect": (
            "EXTERNAL_PILOT_EVIDENCE_PRESENT"
            if records
            else "BLOCKED: no actual outside participant records"
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("records", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    files = sorted(args.records.glob("*.json")) if args.records.is_dir() else [args.records]
    records = [validate(json.loads(path.read_text())) for path in files if path.is_file()]
    report = aggregate(records)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
