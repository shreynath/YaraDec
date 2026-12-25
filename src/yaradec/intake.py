"""Authorized independent-artifact intake and blinded ground-truth reveal."""

from __future__ import annotations

import hashlib
import json
import tempfile
from datetime import date
from pathlib import Path
from typing import Any

from yaradec.production.runner import analyze_file
from yaradec.production.storage import atomic_write, read_regular

REQUIRED = {
    "artifact_path",
    "artifact_sha256",
    "submitting_organization",
    "authorization_status",
    "acquisition_date",
    "claimed_yara_release",
    "compilation_environment",
    "redistribution",
    "source_available",
    "retention_allowed",
    "provenance_class",
    "producer_identifier",
    "authorization_basis",
    "processing_mode",
    "result_retention",
}


class IntakeError(ValueError):
    pass


def validate_record(record: object, base: Path) -> tuple[dict[str, Any], Path]:
    if not isinstance(record, dict) or not REQUIRED.issubset(record):
        raise IntakeError("missing required provenance fields")
    if record["authorization_status"] != "authorized":
        raise IntakeError("artifact is not explicitly authorized")
    if record["redistribution"] not in {"prohibited", "results-only", "permitted"}:
        raise IntakeError("invalid redistribution policy")
    if record["provenance_class"] not in {"A", "B", "C"}:
        raise IntakeError("provenance_class must be A, B, or C")
    if record["processing_mode"] not in {"local-only", "private-service"}:
        raise IntakeError("invalid processing mode")
    if record["result_retention"] not in {"private-evaluation", "aggregate-only"}:
        raise IntakeError("invalid result retention policy")
    for key in ("source_available", "retention_allowed"):
        if type(record[key]) is not bool:
            raise IntakeError(f"{key} must be boolean")
    try:
        date.fromisoformat(record["acquisition_date"])
    except (TypeError, ValueError) as exc:
        raise IntakeError("acquisition_date must be ISO 8601 date") from exc
    if not isinstance(record["submitting_organization"], str) or not record[
        "submitting_organization"
    ].strip():
        raise IntakeError("submitting organization is required")
    for key in ("producer_identifier", "authorization_basis"):
        if not isinstance(record[key], str) or not record[key].strip():
            raise IntakeError(f"{key} is required")
    supplied = record["artifact_sha256"]
    if not isinstance(supplied, str) or len(supplied) != 64:
        raise IntakeError("artifact_sha256 must be lowercase SHA-256")
    try:
        int(supplied, 16)
    except ValueError as exc:
        raise IntakeError("artifact_sha256 must be lowercase SHA-256") from exc
    if supplied != supplied.lower():
        raise IntakeError("artifact_sha256 must be lowercase SHA-256")
    path = Path(record["artifact_path"])
    path = path if path.is_absolute() else base / path
    if path.is_symlink() or not path.is_file():
        raise IntakeError("artifact path must be a regular non-symlink file")
    data = read_regular(path, 128 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != supplied:
        raise IntakeError("artifact hash does not match provenance manifest")
    if record["source_available"] and not record.get("ground_truth_commitment"):
        raise IntakeError("source-known blinded records require a ground-truth commitment")
    if record["source_available"] and record["result_retention"] != "private-evaluation":
        raise IntakeError("blinded evaluation requires private recovered-result retention")
    public = {key: value for key, value in record.items() if key != "artifact_path"}
    return public, path


def evaluate_manifest(manifest: Path, output: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    output.chmod(0o700)
    raw = json.loads(manifest.read_text())
    if not isinstance(raw, dict) or raw.get("schema") != "yaradec.independent-intake/v2":
        raise IntakeError("manifest schema must be yaradec.independent-intake/v2")
    records = raw.get("artifacts") if isinstance(raw, dict) else None
    if not isinstance(records, list):
        raise IntakeError("manifest must contain an artifacts array")
    if (output / "evaluation.json").exists():
        raise IntakeError("first-attempt evaluation already exists")
    from yaradec.pilot.workflow import exclusive

    exclusive(output / "reservation.json", {"schema": "yaradec.legacy-intake-reservation/v1"})
    results = []
    for index, record in enumerate(records):
        try:
            provenance, path = validate_record(record, manifest.parent)
            retention = bool(provenance["retention_allowed"])
            context: Any
            if retention:
                context = _FixedDirectory(output / "retained-store")
            else:
                context = tempfile.TemporaryDirectory(prefix="yaradec-no-retain-")
            with context as store_name:
                result = analyze_file(path, Path(store_name), resume=False)
            recoveries = result.get("recoveries", [])
            private_result_sha256 = None
            if provenance["result_retention"] == "private-evaluation":
                private = output / "private-results" / (provenance["artifact_sha256"] + ".json")
                payload = json.dumps(
                    {
                        "schema": "yaradec.private-recovery/v1",
                        "artifact_sha256": provenance["artifact_sha256"],
                        "recoveries": [
                            {
                                "artifact_id": item["artifact_id"],
                                "status": item["status"],
                                "sources": item.get("sources", {}),
                                "compilation_manifest": item.get("compilation_manifest", {}),
                            }
                            for item in recoveries
                        ],
                    },
                    sort_keys=True,
                ).encode()
                private.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                atomic_write(private, payload + b"\n")
                private.chmod(0o600)
                private_result_sha256 = hashlib.sha256(payload + b"\n").hexdigest()
            results.append(
                {
                    "record": index,
                    "artifact_sha256": provenance["artifact_sha256"],
                    "provenance": provenance,
                    "provenance_class": provenance["provenance_class"],
                    "independently_produced": provenance["provenance_class"] in {"A", "B"},
                    "discovery_status": result["status"],
                    "container_type": result["discovery"]["container_type"],
                    "recognized": bool(result["discovery"].get("candidates")),
                    "structurally_valid": any(
                        candidate.get("status") == "SUPPORTED_COMPILED_YARA"
                        for candidate in result["discovery"].get("candidates", [])
                    ),
                    "recovery_seconds": result.get("duration_seconds"),
                    "recoveries": [
                        {
                            "artifact_id": item["artifact_id"],
                            "status": item["status"],
                            "backend": item["backend"],
                            "verification": item["verification"],
                        }
                        for item in recoveries
                    ],
                    "source_compilation": "NOT_RUN",
                    "structural_validation": "NOT_RUN",
                    "exact_runtime_verification": "NOT_RUN: attested sandbox required",
                    "private_result_sha256": private_result_sha256,
                    "source_ground_truth_revealed": False,
                    "manual_review_required": True,
                    "manual_intervention": False,
                    "raw_artifact_retained": retention,
                }
            )
        except (IntakeError, OSError, ValueError) as exc:
            results.append(
                {
                    "record": index,
                    "status": "ACQUISITION_REJECTED",
                    "category": type(exc).__name__,
                    "detail": str(exc),
                }
            )
    report = {
        "schema": "yaradec.independent-intake-evaluation/v1",
        "attempted": len(records),
        "accepted": sum("artifact_sha256" in item for item in results),
        "rejected": sum(item.get("status") == "ACQUISITION_REJECTED" for item in results),
        "results": results,
        "provenance_counts": {
            label: sum(item.get("provenance_class") == label for item in results)
            for label in ("A", "B", "C")
        },
        "independent_accepted": sum(item.get("independently_produced") is True for item in results),
    }
    exclusive(output / "evaluation.json", report)
    return report


def commitment(files: dict[str, str]) -> str:
    payload = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def reveal_ground_truth(evaluation: Path, reveal: Path, output: Path) -> dict[str, Any]:
    prior = json.loads(evaluation.read_text())
    secrets = json.loads(reveal.read_text())
    if not isinstance(secrets, dict):
        raise IntakeError("reveal document must map artifact hashes to source bundles")
    if output.exists():
        raise IntakeError("blinded reveal result already exists")
    rows = []
    for item in prior.get("results", []):
        sha = item.get("artifact_sha256")
        expected = item.get("provenance", {}).get("ground_truth_commitment")
        bundle = secrets.get(sha)
        if bundle is None:
            rows.append({"artifact_sha256": sha, "status": "SOURCE_UNAVAILABLE"})
            continue
        if not isinstance(bundle, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in bundle.items()
        ):
            raise IntakeError("source bundle must map names to source strings")
        actual = commitment(bundle)
        private_path = evaluation.parent / "private-results" / f"{sha}.json"
        recovered_files: list[str] = []
        recovered_bytes = 0
        private_hash_matches = False
        if private_path.is_file():
            payload = private_path.read_bytes()
            private_hash_matches = hashlib.sha256(payload).hexdigest() == item.get(
                "private_result_sha256"
            )
            private = json.loads(payload)
            recovered = private.get("recoveries", [])
            for recovery in recovered:
                sources = recovery.get("sources", {}) if isinstance(recovery, dict) else {}
                if isinstance(sources, dict):
                    recovered_files.extend(str(name) for name in sources)
                    recovered_bytes += sum(
                        len(value.encode()) for value in sources.values() if isinstance(value, str)
                    )
        rows.append(
            {
                "artifact_sha256": sha,
                "status": "COMMITMENT_MATCH" if actual == expected else "COMMITMENT_MISMATCH",
                "expected_commitment": expected,
                "actual_commitment": actual,
                "source_files": sorted(bundle),
                "reference_source_bytes": sum(len(value.encode()) for value in bundle.values()),
                "recovered_source_files": sorted(recovered_files),
                "recovered_source_bytes": recovered_bytes,
                "private_first_attempt_hash_matches": private_hash_matches,
                "source_compilation": "NOT_RUN",
                "structural_validation": "NOT_RUN",
                "exact_runtime_verification": "NOT_RUN: attested sandbox required",
                "semantic_equivalence": "NOT_CLAIMED",
                "manual_review_required": True,
            }
        )
    report = {"schema": "yaradec.blinded-ground-truth/v1", "results": rows}
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_write(output, json.dumps(report, indent=2).encode() + b"\n")
    return report


class _FixedDirectory:
    def __init__(self, path: Path) -> None:
        self.path = path

    def __enter__(self) -> str:
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return str(self.path)

    def __exit__(self, *args: object) -> None:
        return None
