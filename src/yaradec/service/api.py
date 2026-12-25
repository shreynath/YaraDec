"""Authenticated v1 REST transport. No parsing or native execution in this process."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any, Literal

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from yaradec.production.backends import BACKENDS
from yaradec.production.models import Policy, digest
from yaradec.production.storage import engine_fingerprint
from yaradec.service.objects import Objects
from yaradec.service.queue import Conflict, Queue, Quota


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifact_id: uuid.UUID
    verify: Literal["none", "exact"] = "none"


class BatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    artifacts: list[uuid.UUID] = Field(min_length=1, max_length=50)
    verify: Literal["none", "exact"] = "none"


def public_job(row: dict[str, Any]) -> dict[str, Any]:
    return {
        k: row[k]
        for k in (
            "id",
            "artifact_id",
            "status",
            "created_at",
            "updated_at",
            "attempts",
            "error_category",
            "verify",
        )
    }


def create_app(
    queue: Queue,
    objects: Objects,
    tokens: dict[str, str],
    policy: Policy | None = None,
    native_verification: bool = False,
) -> FastAPI:
    if not tokens or any(len(token_hash) != 64 for token_hash in tokens.values()):
        raise ValueError("configure tenant -> SHA-256 token hashes before starting the API")
    policy = policy or Policy()
    configuration = digest((engine_fingerprint() + policy.fingerprint()).encode())
    from yaradec import __version__

    app = FastAPI(
        title="YaraDec", version=__version__, docs_url=None, redoc_url=None, openapi_url=None
    )
    for tenant in tokens:
        queue.ensure_tenant(tenant)

    def auth(authorization: str | None = Header(default=None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "bearer token required")
        actual = hashlib.sha256(authorization[7:].encode()).hexdigest()
        tenant = next(
            (name for name, expected in tokens.items() if hmac.compare_digest(actual, expected)),
            None,
        )
        if tenant is None:
            raise HTTPException(401, "invalid token")
        queue.rate_limit(tenant)
        return tenant

    @app.middleware("http")
    async def deadline(request: Request, call_next: Any) -> Any:
        try:
            async with asyncio.timeout(policy.job_seconds):
                return await request_id(request, call_next)
        except TimeoutError:
            return JSONResponse({"error": "REQUEST_TIMEOUT"}, status_code=408)

    async def request_id(request: Request, call_next: Any) -> Any:
        request.state.request_id = str(uuid.uuid4())
        # JSON control-plane bodies are small; streaming artifacts have a separate ceiling.
        maximum = policy.max_input_bytes if request.url.path == "/v1/artifacts" else 65536
        length = request.headers.get("content-length")
        if length is not None:
            try:
                if int(length) < 0 or int(length) > maximum:
                    raise ValueError()
            except ValueError:
                return JSONResponse({"error": "REQUEST_TOO_LARGE"}, status_code=413)
        if request.method == "POST" and request.url.path != "/v1/artifacts":
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > maximum:
                    return JSONResponse({"error": "REQUEST_TOO_LARGE"}, status_code=413)
            request._body = bytes(body)
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'"
        )
        return response

    @app.exception_handler(Quota)
    async def quota_error(request: Request, exc: Quota) -> JSONResponse:
        return JSONResponse(
            {"error": "QUOTA_EXCEEDED", "request_id": request.state.request_id}, status_code=429
        )

    @app.exception_handler(Conflict)
    async def conflict_error(request: Request, exc: Conflict) -> JSONResponse:
        return JSONResponse({"error": "IDEMPOTENCY_CONFLICT"}, status_code=409)

    @app.exception_handler(psycopg.OperationalError)
    async def db_error(request: Request, exc: psycopg.OperationalError) -> JSONResponse:
        return JSONResponse({"error": "STORAGE_UNAVAILABLE"}, status_code=503)

    @app.get("/health/live")
    def live() -> dict[str, str]:
        return {"status": "live"}

    @app.get("/health/ready")
    def ready() -> dict[str, str]:
        try:
            with queue.connection() as c:
                c.execute("SELECT version FROM schema_versions WHERE version=3").fetchone()
            objects.ready()
        except Exception:
            raise HTTPException(503, "dependency unavailable") from None
        return {"status": "ready"}

    @app.get("/v1/openapi.json")
    def openapi(tenant: str = Depends(auth)) -> dict[str, Any]:
        return app.openapi()

    @app.post("/v1/artifacts", status_code=201)
    async def upload(request: Request, tenant: str = Depends(auth)) -> dict[str, Any]:
        size = 0
        with tempfile.TemporaryFile() as staging:
            async for chunk in request.stream():
                size += len(chunk)
                if size > policy.max_input_bytes:
                    raise HTTPException(413, "input byte limit exceeded")
                staging.write(chunk)
            staging.seek(0)
            data = staging.read()
        key = digest(data)
        row = await run_in_threadpool(
            queue.add_artifact, tenant, key, size, key, lambda: objects.put(tenant, data)
        )
        return {"id": row["id"], "size": row["size"], "created_at": row["created_at"]}

    @app.get("/v1/artifacts/{ident}")
    def artifact(ident: uuid.UUID, tenant: str = Depends(auth)) -> dict[str, Any]:
        row = queue.artifact(tenant, ident)
        if row is None:
            raise HTTPException(404, "artifact not found")
        return {k: row[k] for k in ("id", "size", "sha256", "created_at")}

    @app.delete("/v1/artifacts/{ident}", status_code=204)
    def delete_artifact(ident: uuid.UUID, tenant: str = Depends(auth)) -> None:
        try:
            deleted = queue.delete_artifact(tenant, ident, lambda key: objects.delete(tenant, key))
        except Conflict:
            raise HTTPException(409, "active analysis prevents artifact deletion") from None
        if not deleted:
            raise HTTPException(404, "artifact not found")

    @app.post("/v1/analyses", status_code=202)
    def submit(
        body: AnalysisRequest,
        tenant: str = Depends(auth),
        idempotency_key: str = Header(min_length=1, max_length=128),
    ) -> dict[str, Any]:
        if body.verify == "exact" and not native_verification:
            raise HTTPException(
                409, "ISOLATION_UNAVAILABLE: production native verification is disabled"
            )
        try:
            return public_job(
                queue.submit(tenant, body.artifact_id, idempotency_key, configuration, body.verify)
            )
        except KeyError:
            raise HTTPException(404, "artifact not found") from None

    @app.post("/v1/batches", status_code=202)
    def submit_batch(
        body: BatchRequest,
        tenant: str = Depends(auth),
        idempotency_key: str = Header(min_length=1, max_length=100),
    ) -> dict[str, Any]:
        results = []
        for i, ident in enumerate(body.artifacts):
            try:
                job = submit(
                    AnalysisRequest(artifact_id=ident, verify=body.verify),
                    tenant,
                    f"{idempotency_key}:{i}",
                )
                results.append({"artifact_id": str(ident), "job": job})
            except (HTTPException, Quota, Conflict) as exc:
                results.append({"artifact_id": str(ident), "error": type(exc).__name__})
        return {"items": results}

    @app.get("/v1/analyses")
    def listing(
        tenant: str = Depends(auth),
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=10000),
    ) -> dict[str, Any]:
        return {"items": [public_job(r) for r in queue.list_jobs(tenant, limit, offset)]}

    @app.get("/v1/analyses/{ident}")
    def status(ident: uuid.UUID, tenant: str = Depends(auth)) -> dict[str, Any]:
        row = queue.job(tenant, ident)
        if row is None:
            raise HTTPException(404, "analysis not found")
        return public_job(row)

    @app.get("/v1/analyses/{ident}/results")
    def results(ident: uuid.UUID, tenant: str = Depends(auth)) -> dict[str, Any]:
        row = queue.job(tenant, ident)
        if row is None:
            raise HTTPException(404, "analysis not found")
        if row["status"] != "COMPLETED":
            raise HTTPException(409, "results not available")
        value: dict[str, Any] = json.loads(
            objects.get(tenant, row["result_key"], policy.max_output_bytes)
        )
        return value

    @app.get("/v1/analyses/{ident}/source")
    def source(ident: uuid.UUID, tenant: str = Depends(auth)) -> dict[str, Any]:
        value = results(ident, tenant)
        recovered = value.get("recoveries", [])
        if not recovered or any(r["status"] != "RECONSTRUCTED" for r in recovered):
            raise HTTPException(409, "complete reconstructed source unavailable")
        return {
            "artifacts": [
                {
                    "artifact_id": r["artifact_id"],
                    "sources": r["sources"],
                    "manifest": r["compilation_manifest"],
                }
                for r in recovered
            ],
            "verification_notice": "Reconstruction alone is not an equivalence guarantee.",
        }

    @app.get("/v1/analyses/{ident}/verification")
    def verification(ident: uuid.UUID, tenant: str = Depends(auth)) -> dict[str, Any]:
        value = results(ident, tenant)
        return {
            "artifacts": [
                {"artifact_id": r["artifact_id"], "verification": r["verification"]}
                for r in value.get("recoveries", [])
            ]
        }

    @app.post("/v1/analyses/{ident}/cancel")
    def cancel(ident: uuid.UUID, tenant: str = Depends(auth)) -> dict[str, Any]:
        if queue.job(tenant, ident) is None:
            raise HTTPException(404, "analysis not found")
        queue.cancel(tenant, ident)
        return status(ident, tenant)

    @app.get("/v1/engines")
    def engines(tenant: str = Depends(auth)) -> dict[str, Any]:
        return {
            "backends": [b.to_dict() for b in BACKENDS],
            "configuration": configuration,
            "production_native_verification": (
                "ADMIN_ENABLED_RUNSC_POOL" if native_verification else "ISOLATION_UNAVAILABLE"
            ),
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics(tenant: str = Depends(auth)) -> str:
        lines = [
            "# HELP yaradec_jobs Current job counts by bounded status.",
            "# TYPE yaradec_jobs gauge",
        ]
        allowed = {"QUEUED", "RUNNING", "COMPLETED", "CANCELLED", "DEAD_LETTER", "EXPIRED"}
        lines.extend(
            f'yaradec_jobs{{status="{r["status"]}"}} {r["count"]}'
            for r in queue.metrics(tenant)
            if r["status"] in allowed
        )
        return "\n".join(lines) + "\n"

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return Path(__file__).with_name("dashboard.html").read_text()

    @app.get("/dashboard.js", response_class=PlainTextResponse)
    def javascript() -> PlainTextResponse:
        return PlainTextResponse(
            Path(__file__).with_name("dashboard.js").read_text(), media_type="text/javascript"
        )

    return app


def from_env() -> FastAPI:
    queue = Queue(os.environ["YARADEC_DATABASE_URL"])
    return create_app(
        queue,
        Objects(
            Path(os.environ.get("YARADEC_OBJECT_ROOT", "/data/objects")),
            os.environ.get("YARADEC_S3_ENDPOINT"),
        ),
        json.loads(os.environ["YARADEC_TOKEN_HASHES"]),
        native_verification=os.environ.get("YARADEC_NATIVE_VERIFICATION") == "runsc-attested",
    )
