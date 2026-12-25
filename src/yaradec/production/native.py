"""Fail-closed production native verification boundary.

Research exact_runtime remains available for trusted fixtures. Untrusted jobs
must use an administrator-provisioned stronger sandbox; Docker alone is not a
sufficient native-code trust boundary. No host libyara fallback exists.
"""

from __future__ import annotations

from yaradec.production.models import Policy, RecoveryResult
from yaradec.verification.sandbox import SandboxFailure, SandboxUnavailable, verify


def verify_exact(artifact: bytes, recovery: RecoveryResult, policy: Policy) -> dict[str, object]:
    try:
        result = verify(artifact, recovery, policy)
        result["requested"] = "exact-4.5.8"
        return result
    except SandboxUnavailable as exc:
        category = str(exc)
    except SandboxFailure as exc:
        return {
            "checks": recovery.verification["checks"],
            "requested": "exact-4.5.8",
            "status": "VERIFICATION_FAILED",
            "error_category": str(exc).split(":", 1)[0],
            "limitations": ["No native verification property was accepted."],
        }
    return {
        "checks": recovery.verification["checks"],
        "requested": "exact-4.5.8",
        "status": "ISOLATION_UNAVAILABLE",
        "error_category": category,
        "limitations": [
            "Production native verification requires an attested Linux runsc host.",
            "No compiled artifact was loaded in libyara; no substitute runtime was used.",
            "Existing research oracle is restricted to trusted laboratory fixtures.",
        ],
    }
