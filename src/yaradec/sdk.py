"""Small typed HTTP client. Bounded retries are limited to safe reads and idempotent jobs."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

if TYPE_CHECKING:
    from yaradec.production.models import DiscoveryReport, Policy


@dataclass(frozen=True)
class Job:
    id: str
    status: str
    artifact_id: str


@dataclass(frozen=True)
class Result:
    data: dict[str, Any]

    @property
    def recovered_source(self) -> str:
        records = self.data.get("recoveries", [])
        if (
            len(records) != 1
            or records[0]["status"] != "RECONSTRUCTED"
            or list(records[0]["sources"]) != ["default"]
        ):
            raise ValueError("use source_bundles to preserve namespaces or partial recovery status")
        return str(records[0]["sources"]["default"])

    @property
    def source_bundles(self) -> list[dict[str, Any]]:
        return [
            {
                "artifact_id": r["artifact_id"],
                "status": r["status"],
                "sources": r["sources"],
                "manifest": r["compilation_manifest"],
            }
            for r in self.data.get("recoveries", [])
        ]


class YaraDecClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        timeout: float = 30,
        retries: int = 2,
        ca_file: str | Path | None = None,
    ) -> None:
        if retries < 0 or retries > 5 or timeout <= 0:
            raise ValueError("invalid timeout/retries")
        self.ssl_context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        self.base = base_url.rstrip("/")
        self.token, self.timeout, self.retries = token, timeout, retries

    def _request(
        self,
        method: str,
        path: str,
        data: bytes | None = None,
        key: str | None = None,
        content_type: str = "application/json",
    ) -> dict[str, Any]:
        headers = {"Authorization": "Bearer " + self.token, "Content-Type": content_type}
        if key:
            headers["Idempotency-Key"] = key
        request = urllib.request.Request(
            self.base + path, data=data, headers=headers, method=method
        )
        attempts = self.retries + 1 if method == "GET" or key else 1
        for i in range(attempts):
            try:
                with urllib.request.urlopen(
                    request, timeout=self.timeout, context=self.ssl_context
                ) as response:
                    result: dict[str, Any] = json.load(response)
                    return result
            except urllib.error.HTTPError as exc:
                if exc.code not in (429, 502, 503, 504) or i + 1 == attempts:
                    raise
            except (urllib.error.URLError, TimeoutError):
                if i + 1 == attempts:
                    raise
            time.sleep(min(2, 0.25 * 2**i))
        raise RuntimeError("request failed")

    def upload(self, path: str | Path) -> str:
        from yaradec.production.storage import read_regular

        data = read_regular(Path(path), 32 * 1024 * 1024)
        return str(
            self._request("POST", "/v1/artifacts", data, content_type="application/octet-stream")[
                "id"
            ]
        )

    def delete(self, artifact_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/v1/artifacts/{uuid.UUID(artifact_id)}")

    def analyze(
        self, artifact_id: str, verify: str = "none", idempotency_key: str | None = None
    ) -> Job:
        data = self._request(
            "POST",
            "/v1/analyses",
            json.dumps({"artifact_id": artifact_id, "verify": verify}).encode(),
            key=idempotency_key or str(uuid.uuid4()),
        )
        return Job(data["id"], data["status"], data["artifact_id"])

    def submit(self, path: str | Path, verify: str = "none") -> Job:
        return self.analyze(self.upload(path), verify)

    def batch(self, artifacts: list[str], verify: str = "none") -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/batches",
            json.dumps({"artifacts": artifacts, "verify": verify}).encode(),
            key=str(uuid.uuid4()),
        )

    def status(self, job_id: str) -> Job:
        data = self._request("GET", "/v1/analyses/" + str(uuid.UUID(job_id)))
        return Job(data["id"], data["status"], data["artifact_id"])

    def result(self, job_id: str) -> Result:
        return Result(self._request("GET", f"/v1/analyses/{uuid.UUID(job_id)}/results"))

    def source(self, job_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/analyses/{uuid.UUID(job_id)}/source")

    def verification(self, job_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/analyses/{uuid.UUID(job_id)}/verification")

    def cancel(self, job_id: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/analyses/{uuid.UUID(job_id)}/cancel", b"")

    def wait(self, job_id: str, timeout: float = 300, poll_seconds: float = 0.5) -> Result:
        if timeout <= 0 or poll_seconds <= 0:
            raise ValueError("timeout/poll_seconds must be positive")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self.status(job_id)
            if job.status == "COMPLETED":
                return self.result(job_id)
            if job.status in ("CANCELLED", "EXPIRED", "DEAD_LETTER"):
                raise RuntimeError("analysis terminated: " + job.status)
            time.sleep(min(poll_seconds, max(0, deadline - time.monotonic())))
        raise TimeoutError("analysis wait deadline exceeded")


API_VERSION = 1


def identify(stream: BinaryIO, policy: Policy | None = None) -> DiscoveryReport:
    """Static, bounded discovery without a native loader or model."""
    from yaradec.production import detect_artifacts

    return detect_artifacts(stream, policy)


def analyze(path: Path, output: Path, *, verify: str = "none") -> dict[str, Any]:
    """Local subprocess recovery; exact requests retain the existing attestation gate."""
    from yaradec.production.models import Policy
    from yaradec.production.runner import analyze_file

    if verify not in {"none", "exact"}:
        raise ValueError("verify must be none or exact")
    return analyze_file(path, output, Policy(), verify, "analyze", True)


def compare(left: Path, right: Path) -> dict[str, Any]:
    """Static artifact claims only; never infer native runtime or universal semantics."""
    from yaradec.verification.claims import compare_artifacts

    return compare_artifacts(left, right)


def capabilities() -> dict[str, Any]:
    from importlib.resources import files

    return json.loads(files("yaradec.data").joinpath("capabilities.json").read_text())
