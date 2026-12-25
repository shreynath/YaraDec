"""Freeze Phase 14 and inspect only approved locations for genuine external evidence."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from yaradec.pilot.records import cohort, sessions

ROOT = Path(__file__).resolve().parents[1]
PHASE14 = ROOT / "build/phase14"
PHASE15 = ROOT / "build/phase15"


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise RuntimeError(f"{path} is not a JSON object")
    return value


def phase14_freeze() -> dict[str, dict[str, Any]]:
    return {
        path.relative_to(ROOT).as_posix(): {"sha256": digest(path), "bytes": path.stat().st_size}
        for path in sorted(PHASE14.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def main() -> None:
    PHASE15.mkdir(parents=True, exist_ok=True)
    freeze_path = PHASE15 / "phase14-freeze.json"
    current = phase14_freeze()
    if freeze_path.exists():
        frozen = load(freeze_path)
        mismatches = [
            name
            for name, record in frozen.items()
            if name not in current or current[name] != record
        ]
        unexpected = sorted(set(current) - set(frozen))
    else:
        with freeze_path.open("x") as target:
            json.dump(current, target, sort_keys=True)
            target.write("\n")
        freeze_path.chmod(0o444)
        frozen, mismatches, unexpected = current, [], []

    release = load(PHASE14 / "release/manifest.json")
    release_checks: dict[str, bool] = {}
    for name, record in release["files"].items():
        path = PHASE14 / "release" / name
        release_checks[name] = path.is_file() and digest(path) == record["sha256"]
    for record in release["packages"]:
        path = ROOT / record["path"]
        release_checks[path.name] = path.is_file() and digest(path) == record["sha256"]

    bundle_locations = (
        PHASE14 / "external-bundles",
        PHASE15 / "authorized-intake/evidence-bundles",
    )
    session_locations = (
        PHASE14 / "external-pilot-sessions",
        PHASE15 / "participant-sessions",
    )
    artifact_locations = (PHASE15 / "authorized-intake/artifacts",)
    bundle_files = [path for location in bundle_locations for path in location.glob("*.json")]
    session_files = [path for location in session_locations for path in location.glob("*.json")]
    artifact_files = [
        path
        for location in artifact_locations
        for path in location.glob("*")
        if path.is_file() and not path.is_symlink()
    ]

    # Aggregate across locations without copying content into Phase 15.
    external = {
        "independent_artifacts": 0,
        "class_counts": {"A": 0, "B": 0},
        "independent_producers": 0,
        "completed_blinded_evaluations": 0,
        "submitted": 0,
        "status": "BLOCKED_EXTERNAL_ARTIFACTS",
        "reports": [],
    }
    producer_ids: set[str] = set()
    for location in bundle_locations:
        report = cohort(location)
        external["reports"].append(report)
        external["submitted"] += report["submitted"]
        external["independent_artifacts"] += report["independent_artifacts"]
        external["class_counts"]["A"] += report["class_counts"]["A"]
        external["class_counts"]["B"] += report["class_counts"]["B"]
        producer_ids.update(report["producers"])
    external["independent_producers"] = len(producer_ids)
    if external["independent_artifacts"]:
        external["status"] = "EXTERNAL_EVIDENCE_REQUIRES_REVIEW"

    pilot_reports = [sessions(location) for location in session_locations]
    pilot = {
        "participants": sum(report["participants"] for report in pilot_reports),
        "completed_participants": sum(report["completed_participants"] for report in pilot_reports),
        "sessions": sum(report["sessions"] for report in pilot_reports),
        "independent_completions": sum(
            report["independent_completions"] for report in pilot_reports
        ),
        "assisted_completions": sum(report["assisted_completions"] for report in pilot_reports),
        "blocked_sessions": sum(report["blocked_sessions"] for report in pilot_reports),
        "support_interventions": sum(report["support_interventions"] for report in pilot_reports),
        "security_privacy_concerns": sum(
            report["security_privacy_concerns"] for report in pilot_reports
        ),
        "tasks_attempted": sum(report["tasks_attempted"] for report in pilot_reports),
        "tasks_completed": sum(report["tasks_completed"] for report in pilot_reports),
        "pilot_completed": any(report["pilot_completed"] for report in pilot_reports),
        "status": "BLOCKED_EXTERNAL_PARTICIPANTS",
        "reports": pilot_reports,
    }
    if pilot["pilot_completed"]:
        pilot["status"] = "EXTERNAL_PILOT_REQUIRES_REVIEW"

    report = {
        "schema": "yaradec.phase15-baseline-audit/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "candidate": release["version"],
        "git_commit": None,
        "phase14_files_frozen": len(frozen),
        "phase14_freeze_mismatches": mismatches,
        "phase14_unexpected_files": unexpected,
        "phase14_preserved": not mismatches and not unexpected,
        "release_checks": release_checks,
        "release_integrity_passed": bool(release_checks) and all(release_checks.values()),
        "approved_intake_locations": [
            path.relative_to(ROOT).as_posix() for path in bundle_locations + artifact_locations
        ],
        "participant_session_locations": [
            path.relative_to(ROOT).as_posix() for path in session_locations
        ],
        "files_found": {
            "evidence_bundles": len(bundle_files),
            "raw_artifacts": len(artifact_files),
            "participant_sessions": len(session_files),
        },
        "external_artifacts": external,
        "external_pilot": pilot,
        "operator_approval_present": (PHASE14 / "operator-approval.json").is_file()
        or (PHASE15 / "operator-approval.json").is_file(),
        "outside_parties_contacted": False,
        "published": False,
    }
    (PHASE15 / "baseline-audit.json").write_text(json.dumps(report, indent=2) + "\n")
    (PHASE15 / "external-cohort.json").write_text(json.dumps(external, indent=2) + "\n")
    (PHASE15 / "external-pilot-report.json").write_text(json.dumps(pilot, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not report["phase14_preserved"] or not report["release_integrity_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
