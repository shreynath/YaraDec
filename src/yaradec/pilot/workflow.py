"""Blinded first-attempt ledger and explicitly consented metadata exports.

Exclusive filesystem records prevent accidental reruns. Hashes detect modification
against a separately witnessed seal; they are not WORM storage or scientific proof.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import tempfile
from dataclasses import fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from yaradec import __version__
from yaradec.pilot.schema import canonical, check
from yaradec.production.models import Policy, RecoveryResult
from yaradec.production.runner import analyze_file
from yaradec.production.storage import Store, engine_fingerprint, read_regular
from yaradec.verification.independent_arena import CheckError
from yaradec.verification.independent_arena import check as structural_check


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now() -> str:
    return datetime.now(UTC).isoformat()


def load(path: Path) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    return json.loads(read_regular(path, 4 * 1024**2), object_pairs_hook=pairs)


def exclusive(path: Path, value: object) -> None:
    payload = canonical(value) + b"\n"
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o400)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def evaluate(
    path: Path,
    provenance_path: Path,
    ledger: Path,
    *,
    exact: bool = False,
    adaptation: str | None = None,
) -> Path:
    provenance = load(provenance_path)
    check(provenance, "provenance-v3")
    if provenance["source_ground_truth_available"] != bool(provenance["ground_truth_commitment"]):
        raise ValueError("source availability requires a precommitted ground-truth digest")
    if provenance["source_ground_truth_available"] and not provenance["retain_recovered_source"]:
        raise ValueError("ground-truth evaluation requires private recovered-source retention")
    if provenance["known_fixture_reuse"] and provenance["provenance_class"] in {"A", "B"}:
        raise ValueError("known fixture reuse cannot qualify as independent provenance")
    policy = Policy()
    data = read_regular(path, policy.max_input_bytes)
    digest = sha(data)
    if digest != provenance["artifact_sha256"]:
        raise ValueError("input hash does not match provenance")
    ledger.mkdir(parents=True, exist_ok=True, mode=0o700)
    if ledger.is_symlink():
        raise ValueError("symlink ledger rejected")
    root = ledger / digest
    previous = None
    if adaptation:
        import re

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", adaptation):
            raise ValueError("adaptation identifier must be a safe pseudonym")
        previous = verify_attempt(root)["seal"]
        root = root / ("post-adaptation-" + adaptation)
    # Exclusive reservation occurs before reconstruction. Interrupted attempts remain reserved.
    root.mkdir(mode=0o700)
    started = now()
    tool = {
        "version": __version__,
        "source_tree_sha256": engine_fingerprint(),
        "policy_sha256": policy.fingerprint(),
        "python": platform.python_version(),
        "platform": platform.system() + "-" + platform.machine(),
    }
    reservation = {
        "schema": "yaradec.attempt-reservation/v1",
        "input_sha256": digest,
        "provenance": provenance,
        "tool": tool,
        "started_at": started,
        "post_adaptation_of": previous,
        "source_used_by_recovery": False,
    }
    exclusive(root / "reservation.json", reservation)
    errors: list[str] = []
    recovered: list[dict[str, Any]] = []
    structural: list[bool] = []
    result: dict[str, Any] = {}
    try:
        with tempfile.TemporaryDirectory(prefix="yaradec-pilot-") as temporary:
            work = Path(temporary)
            snapshot = work / "input"
            snapshot.write_bytes(data)
            # Only snapshot bytes enter the recovery child; no manifest or answer key.
            result = analyze_file(snapshot, work / "store", policy, resume=False)
            recovered = result.get("recoveries", [])
            store = Store(work / "store")
            for item in recovered:
                artifact = store.path("objects", item["artifact_id"])
                try:
                    structural_check(artifact)
                    structural.append(True)
                except (CheckError, ValueError, OSError):
                    structural.append(False)
                if exact and item["status"] == "RECONSTRUCTED":
                    from yaradec.production.native import verify_exact

                    names = {field.name for field in fields(RecoveryResult)}
                    recovery = RecoveryResult(**{k: v for k, v in item.items() if k in names})
                    item["verification"] = verify_exact(artifact.read_bytes(), recovery, policy)
            if provenance["permission_to_retain"]:
                fd = os.open(root / "input.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
            if provenance["retain_recovered_source"]:
                exclusive(root / "private-recovery.json", {"recoveries": recovered})
    except Exception as exc:
        # Keep failure categories, never exception messages containing private content.
        errors.append(type(exc).__name__)
    rules = [rule for item in recovered for rule in item.get("rules", [])]
    verifications = [r.get("verification", {}) for r in recovered]
    native = [v for v in verifications if v.get("requested") == "exact-4.5.8"]
    runtime = "NOT_RUN"
    if native:
        runtime = next((v["status"] for v in native if v["status"] != "VERIFIED"), "VERIFIED")
        if len(native) != len(recovered) and runtime == "VERIFIED":
            runtime = "NOT_RUN"
    compilation = "NOT_RUN"
    if native and all(
        any(c.get("property") == "compile" and c.get("passed") is True for c in v.get("checks", []))
        for v in native
    ):
        compilation = "PASSED" if len(native) == len(recovered) else "NOT_RUN"
    attested = [v.get("sandbox", {}).get("attestation_id") for v in native]
    sources = [item.get("sources", {}) for item in recovered]
    metadata = {
        "tool": tool,
        "input_sha256": digest,
        "provenance_class": provenance["provenance_class"],
        "producer_identifier": provenance["producer_identifier"],
        "participant_id": provenance["participant_id"],
        "provenance": provenance,
        "format": result.get("discovery", {}).get("container_type", "unknown"),
        "recovery": {
            "status": "FAILED"
            if errors
            else (
                "RECONSTRUCTED"
                if recovered and all(r["status"] == "RECONSTRUCTED" for r in recovered)
                else "PARTIAL"
                if recovered
                else result.get("status", "FAILED")
            ),
            "rule_count": len(rules),
            "reconstructed_rules": sum(r["status"] == "RECONSTRUCTED" for r in rules),
            "unsupported_rules": sum(r["status"] != "RECONSTRUCTED" for r in rules),
            "ambiguous_patterns": sum(
                bool(p.get("ambiguity")) for r in rules for p in r.get("patterns", [])
            ),
        },
        "verification": {
            "structural": ("PASSED" if all(structural) else "FAILED") if structural else "NOT_RUN",
            "compile": compilation,
            "runtime": runtime,
            "samples": sum(v.get("comparison", {}).get("samples", 0) for v in native),
            "attestation_sha256": attested[0] if attested else None,
            "engine": "yara-4.5.8" if compilation == "PASSED" else None,
        },
        "metrics": {
            "duration_seconds": result.get("duration_seconds", 0),
            "peak_rss_bytes": max((r.get("peak_rss_bytes", 0) for r in recovered), default=0),
            "cpu_seconds": result.get("cpu_seconds"),
            "input_bytes": len(data),
        },
        "source_sha256": sha(canonical(sources)) if recovered else None,
        "errors": errors + ([result["error_category"]] if "error_category" in result else []),
        "sealed_at": now(),
    }
    attempt = {
        "schema": "yaradec.first-attempt/v1",
        "metadata": metadata,
        "reservation_sha256": sha(read_regular(root / "reservation.json", 4 * 1024**2)),
        "private_recovery_sha256": sha((root / "private-recovery.json").read_bytes())
        if (root / "private-recovery.json").exists()
        else None,
        "source_used_by_recovery": False,
        "post_adaptation_of": previous,
    }
    exclusive(root / "attempt.json", attempt)
    exclusive(root / "seal.json", {"sha256": sha(read_regular(root / "attempt.json", 4 * 1024**2))})
    return root


def verify_attempt(root: Path) -> dict[str, Any]:
    raw = read_regular(root / "attempt.json", 4 * 1024**2)
    seal = load(root / "seal.json")["sha256"]
    attempt = load(root / "attempt.json")
    if sha(raw) != seal or attempt.get("schema") != "yaradec.first-attempt/v1":
        raise ValueError("first-attempt seal mismatch")
    if sha(read_regular(root / "reservation.json", 4 * 1024**2)) != attempt["reservation_sha256"]:
        raise ValueError("first-attempt reservation mismatch")
    if attempt["source_used_by_recovery"] is not False:
        raise ValueError("source-assisted attempt rejected")
    if (
        attempt["private_recovery_sha256"]
        and sha(read_regular(root / "private-recovery.json", Policy().max_output_bytes))
        != attempt["private_recovery_sha256"]
    ):
        raise ValueError("private recovery digest mismatch")
    return {"attempt": attempt, "seal": seal}


def export_bundle(root: Path, consent_path: Path, output: Path) -> dict[str, Any]:
    verified = verify_attempt(root)
    metadata = verified["attempt"]["metadata"]
    if not metadata["provenance"]["permission_to_disclose_results"]:
        raise ValueError("provenance prohibits result disclosure")
    consent = load(consent_path)
    check(consent, "export-consent-v1")
    payload = {
        "schema": "yaradec.evidence-bundle/v1",
        "consent": consent,
        "metadata": {key: metadata[key] for key in consent["permitted_fields"]},
        "first_attempt_sha256": verified["seal"],
    }
    bundle = {
        **payload,
        "integrity": {"algorithm": "sha256", "payload_sha256": sha(canonical(payload))},
    }
    validate_bundle(bundle)
    exclusive(output, bundle)
    return bundle


def validate_bundle(bundle: Any) -> None:
    check(bundle, "evidence-bundle-v1")
    if set(bundle["metadata"]) != set(bundle["consent"]["permitted_fields"]):
        raise ValueError("exported fields differ from consent")
    payload = {key: value for key, value in bundle.items() if key != "integrity"}
    if bundle["integrity"]["payload_sha256"] != sha(canonical(payload)):
        raise ValueError("bundle integrity mismatch")
    provenance = bundle["metadata"].get("provenance")
    if provenance:
        if not provenance["permission_to_disclose_results"]:
            raise ValueError("provenance prohibits disclosure")
        for key in ("provenance_class", "producer_identifier", "participant_id"):
            if key in bundle["metadata"] and bundle["metadata"][key] != provenance[key]:
                raise ValueError("inconsistent provenance")
        if (
            bundle["metadata"].get("input_sha256", provenance["artifact_sha256"])
            != (provenance["artifact_sha256"])
        ):
            raise ValueError("inconsistent artifact identity")


def reveal(root: Path, source: Path, output: Path) -> None:
    verified = verify_attempt(root)
    prior = verified["attempt"]
    reference = load(source)
    if (
        not isinstance(reference, dict)
        or not reference
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in reference.items())
    ):
        raise ValueError("ground truth must map namespaces to source strings")
    expected = prior["metadata"]["provenance"]["ground_truth_commitment"]
    if sha(canonical(reference)) != expected:
        raise ValueError("ground-truth commitment mismatch")
    if not prior["private_recovery_sha256"]:
        raise ValueError("private first-attempt recovery unavailable")
    private = load(root / "private-recovery.json")
    recovered = [r.get("sources", {}) for r in private["recoveries"]]
    exclusive(
        output,
        {
            "schema": "yaradec.blinded-review/v1",
            "first_attempt_sha256": verified["seal"],
            "commitment_matches": True,
            "private_recovery_hash_matches": True,
            "source_text_equal": len(recovered) == 1 and recovered[0] == reference,
            "semantic_equivalence": "NOT_CLAIMED",
            "compile": "NOT_RUN",
            "runtime": "NOT_RUN",
            "independent_evaluator_review": "REQUIRED",
        },
    )
