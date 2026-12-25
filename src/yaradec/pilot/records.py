"""Participant and cohort summaries retain negative results and honest denominators."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from yaradec.pilot.schema import check
from yaradec.pilot.workflow import load, validate_bundle

TASKS = {
    "install_or_access",
    "confirm_readiness",
    "submit_artifact",
    "retrieve_source",
    "inspect_verification",
    "export_bundle",
    "submit_batch",
    "identify_unsupported",
    "delete_data",
    "report_feedback",
}


def sessions(directory: Path) -> dict[str, Any]:
    records, rejected = [], []
    for path in sorted(directory.glob("*.json")):
        try:
            record = load(path)
            check(record, "pilot-session-v2")
            if {t["task"] for t in record["tasks"]} != TASKS:
                raise ValueError("missing or duplicate tasks")
            if datetime.fromisoformat(record["completed_at"]) < datetime.fromisoformat(
                record["started_at"]
            ):
                raise ValueError("reversed timestamps")
            if record["session_kind"] == "independent" and record["support_interventions"]:
                raise ValueError("assisted session labelled independent")
            records.append(record)
        except (ValueError, OSError, KeyError, TypeError):
            rejected.append(path.name)
    external = [
        r
        for r in records
        if r["external_participant"]
        and r["authorization_confirmed"]
        and r["session_kind"] != "internal-simulation"
        and set(r["provenance_classes"]) <= {"A", "B"}
    ]

    def complete(r: dict[str, Any]) -> bool:
        return (
            r["session_kind"] in {"independent", "assisted"}
            and all(
                t["status"] == "completed"
                or (
                    t["task"] == "submit_batch"
                    and t["status"] == "not-applicable"
                    and t["notes"].strip()
                )
                for t in r["tasks"]
            )
            and not r["security_privacy_concerns"]
        )

    completed = {r["participant_id"] for r in external if complete(r)}
    return {
        "schema": "yaradec.pilot-report/v2",
        "sessions": len(external),
        "participants": len({r["participant_id"] for r in external}),
        "completed_participants": len(completed),
        "independent_completions": sum(
            complete(r) and r["session_kind"] == "independent" for r in external
        ),
        "assisted_completions": sum(
            complete(r) and r["session_kind"] == "assisted" for r in external
        ),
        "blocked_sessions": sum(r["session_kind"] == "blocked" for r in external),
        "internal_simulations": sum(r["session_kind"] == "internal-simulation" for r in records),
        "support_interventions": sum(r["support_interventions"] for r in external),
        "security_privacy_concerns": sum(len(r["security_privacy_concerns"]) for r in external),
        "rejected_records": rejected,
        "pilot_completed": len(completed) >= 3
        and not rejected
        and not any(r["security_privacy_concerns"] for r in external),
        "tasks_attempted": sum(
            t["status"] != "not-applicable" for r in external for t in r["tasks"]
        ),
        "tasks_completed": sum(t["status"] == "completed" for r in external for t in r["tasks"]),
        "task_durations": {
            task: [t["seconds"] for r in external for t in r["tasks"] if t["task"] == task]
            for task in sorted(TASKS)
        },
    }


def cohort(directory: Path) -> dict[str, Any]:
    producers: dict[str, dict[str, int]] = {}
    seen: set[str] = set()
    counts = {k: 0 for k in ("A", "B", "C", "UNKNOWN")}
    submitted = rejected = duplicate = incomplete = 0
    for path in sorted(directory.glob("*.json")):
        submitted += 1
        try:
            bundle = load(path)
            validate_bundle(bundle)
            m = bundle["metadata"]
            required = {"provenance", "input_sha256", "recovery", "verification"}
            if not required <= m.keys():
                incomplete += 1
                continue
            p = m["provenance"]
            if m["input_sha256"] in seen:
                duplicate += 1
                continue
            seen.add(m["input_sha256"])
            counts[p["provenance_class"]] += 1
            if p["provenance_class"] not in {"A", "B"}:
                continue
            row = producers.setdefault(
                p["producer_identifier"],
                {
                    k: 0
                    for k in (
                        "submitted",
                        "provenance_accepted",
                        "structurally_valid",
                        "complete",
                        "partial",
                        "unsupported_or_failed",
                        "runtime_verified",
                        "disagreements",
                        "inconclusive",
                    )
                },
            )
            row["submitted"] += 1
            accepted = (
                p["overlap_review"] == "independent-confirmed" and not p["known_fixture_reuse"]
            )
            row["provenance_accepted"] += accepted
            row["structurally_valid"] += m["verification"]["structural"] == "PASSED"
            status = m["recovery"]["status"]
            row["complete"] += status == "RECONSTRUCTED"
            row["partial"] += status == "PARTIAL"
            row["unsupported_or_failed"] += status not in {"RECONSTRUCTED", "PARTIAL"}
            runtime = m["verification"]["runtime"]
            row["runtime_verified"] += runtime == "VERIFIED"
            row["disagreements"] += runtime == "DISAGREEMENT"
            row["inconclusive"] += runtime not in {"VERIFIED", "DISAGREEMENT"}
        except (ValueError, OSError, KeyError, TypeError):
            rejected += 1
    independent = counts["A"] + counts["B"]
    return {
        "schema": "yaradec.external-cohort/v1",
        "submitted": submitted,
        "class_counts": counts,
        "producers": producers,
        "independent_producers": len(producers),
        "rejected": rejected,
        "duplicates": duplicate,
        "insufficient_disclosure": incomplete,
        "independent_artifacts": independent,
        "status": "EVIDENCE_REQUIRES_REVIEW" if independent else "BLOCKED_EXTERNAL_ARTIFACTS",
        "limitations": [
            "Hashes and producer declarations do not establish independence.",
            "Near duplicates and source overlap require designated reviewer evidence.",
            "Metadata-only results do not establish blinded ground-truth evaluation.",
        ],
    }
