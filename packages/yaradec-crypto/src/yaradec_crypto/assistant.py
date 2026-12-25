"""Strict public-fact boundary for optional local models; never accepts key/plaintext bytes."""

from __future__ import annotations

import json
from typing import Any

from .core import CryptoError, strict_json

ALGORITHMS = {
    "UNKNOWN",
    "RSA-OAEP",
    "AES-GCM",
    "ChaCha20-Poly1305",
    "AES-CBC",
    "Base64",
    "SHA256",
    "RSA+AES-GCM",
}
KINDS = {
    "container",
    "api",
    "encoding",
    "digest",
    "opaque",
    "yara_indicator",
    "key_wrap",
    "payload",
}
FINDINGS = {"NONE", "UNKNOWN", "NO_INTEGRITY", "NONCE_REVIEW", "DETECTION_ONLY"}
ACTIONS = {"ANALYZE_ONLY", "KEY_REQUIRED", "DECRYPT_AEAD", "DECODE", "ABSTAIN"}
WORKFLOWS = {
    "UNKNOWN",
    "ENCODE",
    "HASH",
    "AEAD",
    "OAEP_UNWRAP_THEN_AEAD",
    "UNAUTHENTICATED",
    "DETECTION",
}


def public_request(task: str, evidence: list[dict[str, Any]]) -> dict[str, Any]:
    if (
        not isinstance(task, str)
        or task not in "ABCDE"
        or len(task) != 1
        or not isinstance(evidence, list)
        or not 1 <= len(evidence) <= 12
    ):
        raise CryptoError("INVALID_MODEL_REQUEST")
    allowed = {
        "id",
        "kind",
        "algorithm",
        "key_bits",
        "nonce_bytes",
        "tag_bytes",
        "literal_nonce",
        "key_available",
        "authorized",
        "link",
    }
    seen: set[str] = set()
    for fact in evidence:
        if (
            not isinstance(fact, dict)
            or set(fact) - allowed
            or not {"id", "kind", "algorithm"} <= set(fact)
        ):
            raise CryptoError("PRIVATE_OR_UNSUPPORTED_MODEL_FIELD")
        ident = fact["id"]
        if (
            not isinstance(ident, str)
            or ident not in {f"E{i}" for i in range(1, 13)}
            or ident in seen
        ):
            raise CryptoError("INVALID_EVIDENCE_ID")
        seen.add(ident)
        if (
            not isinstance(fact["kind"], str)
            or not isinstance(fact["algorithm"], str)
            or fact["kind"] not in KINDS
            or fact["algorithm"] not in ALGORITHMS
        ):
            raise CryptoError("UNSUPPORTED_PUBLIC_FACT")
        for key in ("key_bits", "nonce_bytes", "tag_bytes"):
            if key in fact and (type(fact[key]) is not int or not 0 <= fact[key] <= 16384):
                raise CryptoError("INVALID_PARAMETER_FACT")
        for key in ("literal_nonce", "key_available", "authorized"):
            if key in fact and type(fact[key]) is not bool:
                raise CryptoError("INVALID_BOOLEAN_FACT")
        if "link" in fact and fact["link"] not in ("L1", "L2"):
            raise CryptoError("INVALID_LINK")
    return {"task": task, "evidence": evidence}


def deterministic_assessment(request: dict[str, Any]) -> dict[str, Any]:
    """Deliberately conservative evidence rules, not a general cryptographic proof engine."""
    if not isinstance(request, dict) or set(request) != {"task", "evidence"}:
        raise CryptoError("INVALID_MODEL_REQUEST")
    req = public_request(request["task"], request["evidence"])
    facts = req["evidence"]
    known = [f for f in facts if f["algorithm"] != "UNKNOWN"]
    result = {
        "algorithm": "UNKNOWN",
        "workflow": "UNKNOWN",
        "action": "ABSTAIN",
        "finding": "UNKNOWN",
        "evidence": [f["id"] for f in facts],
    }
    if not known:
        return result
    algorithms = {f["algorithm"] for f in known}
    hybrid = (
        len(known) == 2
        and algorithms == {"RSA-OAEP", "AES-GCM"}
        and {f["kind"] for f in known} == {"key_wrap", "payload"}
        and known[0].get("link") is not None
        and known[0].get("link") == known[1].get("link")
    )
    if len(algorithms) > 1 and not hybrid:
        return result
    alg = "RSA+AES-GCM" if hybrid else known[0]["algorithm"]
    workflow = {
        "AES-GCM": "AEAD",
        "ChaCha20-Poly1305": "AEAD",
        "RSA-OAEP": "UNAUTHENTICATED",
        "AES-CBC": "UNAUTHENTICATED",
        "Base64": "ENCODE",
        "SHA256": "HASH",
        "RSA+AES-GCM": "OAEP_UNWRAP_THEN_AEAD",
    }[alg]
    finding = "NO_INTEGRITY" if workflow == "UNAUTHENTICATED" else "NONE"
    action = "ANALYZE_ONLY"
    if any(f["kind"] == "yara_indicator" for f in facts):
        workflow, finding = "DETECTION", "DETECTION_ONLY"
    elif alg == "Base64":
        action = "DECODE"
    elif workflow in ("AEAD", "OAEP_UNWRAP_THEN_AEAD"):
        payload = next(
            (f for f in known if f["algorithm"] in {"AES-GCM", "ChaCha20-Poly1305"}), None
        )
        if payload is None or payload.get("nonce_bytes") != 12 or payload.get("tag_bytes") != 16:
            action = "ABSTAIN"
            finding = "UNKNOWN"
        elif any(f.get("literal_nonce", False) for f in known):
            action, finding = "ANALYZE_ONLY", "NONCE_REVIEW"
        elif not all(f.get("key_available", False) for f in known):
            action = "KEY_REQUIRED"
        elif all(f.get("authorized", False) for f in known):
            action = "DECRYPT_AEAD"
    elif alg in {"RSA-OAEP", "AES-CBC"}:
        action = (
            "KEY_REQUIRED"
            if not all(f.get("key_available", False) for f in known)
            else "ANALYZE_ONLY"
        )
    return {
        "algorithm": alg,
        "workflow": workflow,
        "action": action,
        "finding": finding,
        "evidence": [f["id"] for f in facts],
    }


def parse_proposal(text: str) -> dict[str, Any]:
    if len(text) > 8192:
        raise CryptoError("MODEL_OUTPUT_LIMIT")
    result = strict_json(text.encode())
    if set(result) != {"algorithm", "workflow", "action", "finding", "evidence"}:
        raise CryptoError("INVALID_MODEL_SCHEMA")
    for key, values in (
        ("algorithm", ALGORITHMS),
        ("workflow", WORKFLOWS),
        ("action", ACTIONS),
        ("finding", FINDINGS),
    ):
        if not isinstance(result[key], str) or result[key] not in values:
            raise CryptoError("INVALID_MODEL_SCHEMA")
    ids = result["evidence"]
    if (
        not isinstance(ids, list)
        or not 1 <= len(ids) <= 12
        or any(not isinstance(i, str) for i in ids)
    ):
        raise CryptoError("INVALID_MODEL_SCHEMA")
    if len(set(ids)) != len(ids) or any(i not in {f"E{k}" for k in range(1, 13)} for i in ids):
        raise CryptoError("INVALID_MODEL_SCHEMA")
    return result


def validate_proposal(request: dict[str, Any], text: str) -> dict[str, Any]:
    reference = deterministic_assessment(request)
    try:
        proposal = parse_proposal(text)
    except CryptoError:
        return {"accepted": False, "assessment": reference, "source": "DETERMINISTIC_FALLBACK"}
    accepted = proposal == reference
    return {
        "accepted": accepted,
        "assessment": reference,
        "source": "VERIFIED_MODEL_PROPOSAL" if accepted else "DETERMINISTIC_FALLBACK",
    }


def messages(request: dict[str, Any]) -> list[dict[str, str]]:
    if not isinstance(request, dict) or set(request) != {"task", "evidence"}:
        raise CryptoError("INVALID_MODEL_REQUEST")
    req = public_request(request["task"], request["evidence"])
    instructions = (
        "Analyze only supplied public facts; unknown is allowed. No keys/plaintext are supplied. "
        "Output only JSON with exactly algorithm, workflow, action, finding, evidence. "
        "algorithm: "
        + ",".join(sorted(ALGORITHMS))
        + ". workflow: "
        + ",".join(sorted(WORKFLOWS))
        + ". action: "
        + ",".join(sorted(ACTIONS))
        + ". finding: "
        + ",".join(sorted(FINDINGS))
        + ". evidence: all relevant E identifiers. "
        "A is algorithm identification; B workflow; C decryption orchestration; D configuration "
        "review; E YARA detection explanation. Always provide all five fields. Do not execute. "
        "Raw OAEP and CBC lack integrity. Linked RSA key_wrap and AES-GCM payload form a hybrid. "
        "GCM/ChaCha need 12-byte nonce and 16-byte tag; unknown parameters require abstention. "
        "No key means KEY_REQUIRED; no authorization means ANALYZE_ONLY. A literal nonce means "
        "NONCE_REVIEW and ANALYZE_ONLY, not proven breakage. YARA indicators mean DETECTION_ONLY. "
        "Unknown or conflicting unlinked algorithms require UNKNOWN/ABSTAIN. "
        "Hashes cannot be reversed. Base64 uses DECODE; SHA256 uses HASH/ANALYZE_ONLY."
    )
    return [
        {"role": "system", "content": instructions},
        {"role": "user", "content": json.dumps(req, sort_keys=True)},
    ]
