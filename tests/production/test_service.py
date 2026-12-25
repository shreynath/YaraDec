# ruff: noqa: E402
from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")
pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from yaradec.production.models import Policy, digest
from yaradec.production.storage import engine_fingerprint
from yaradec.service.api import create_app
from yaradec.service.objects import Objects
from yaradec.service.queue import Conflict, Queue
from yaradec.service.worker import process_one

pytestmark = pytest.mark.skipif(
    not os.environ.get("YARADEC_TEST_DSN"), reason="owned PostgreSQL integration instance required"
)


@pytest.fixture
def queue() -> Queue:
    q = Queue(os.environ["YARADEC_TEST_DSN"])
    q.migrate()
    return q


@pytest.fixture
def tenant(queue: Queue) -> str:
    name = "test-" + str(uuid.uuid4())
    queue.ensure_tenant(name)
    return name


@pytest.fixture(autouse=True)
def clean_test_tenants(queue: Queue):  # type: ignore[no-untyped-def]
    def clean() -> None:
        with queue.connection() as connection:
            connection.execute("DELETE FROM audit_events WHERE tenant LIKE 'test-%'")
            connection.execute("DELETE FROM jobs WHERE tenant LIKE 'test-%'")
            connection.execute("DELETE FROM artifacts WHERE tenant LIKE 'test-%'")
            connection.execute("DELETE FROM tenants WHERE id LIKE 'test-%'")

    clean()
    yield
    clean()


def make_job(queue: Queue, tenant: str):  # type: ignore[no-untyped-def]
    artifact = queue.add_artifact(tenant, "a" * 64, 3, "a" * 64)
    cfg = digest((engine_fingerprint() + Policy().fingerprint()).encode())
    return queue.submit(tenant, artifact["id"], str(uuid.uuid4()), cfg, "none")


def test_lease_expiry_fencing_and_retry(queue: Queue, tenant: str) -> None:
    job = make_job(queue, tenant)
    first = queue.claim("first")
    assert first and first["id"] == job["id"]
    with queue.connection() as c:
        c.execute("UPDATE jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (job["id"],))
    second = queue.claim("second")
    assert second and second["id"] == job["id"] and second["attempts"] == 2
    assert not queue.finish(job["id"], "first", "b" * 64)
    assert not queue.heartbeat(job["id"], "first")
    assert queue.finish(job["id"], "second", "b" * 64)
    assert not queue.finish(job["id"], "second", "c" * 64)


def test_cancellation_and_dead_letter(queue: Queue, tenant: str) -> None:
    job = make_job(queue, tenant)
    assert queue.cancel(tenant, job["id"])
    assert queue.job(tenant, job["id"])["status"] == "CANCELLED"  # type: ignore[index]
    job = make_job(queue, tenant)
    assert queue.claim("owner")
    with queue.connection() as c:
        c.execute(
            "UPDATE jobs SET attempts=max_attempts,lease_until=now()-interval '1 second' "
            "WHERE id=%s",
            (job["id"],),
        )
    queue.sweep()
    assert queue.job(tenant, job["id"])["status"] == "DEAD_LETTER"  # type: ignore[index]


def test_api_contract_worker_and_tenant_isolation(
    queue: Queue, tmp_path: Path, tenant: str
) -> None:
    other = tenant + "-other"
    objects = Objects(tmp_path / "objects")
    app = create_app(
        queue,
        objects,
        {tenant: hashlib.sha256(b"one").hexdigest(), other: hashlib.sha256(b"two").hexdigest()},
    )
    with TestClient(app) as client:
        a = {"Authorization": "Bearer one"}
        b = {"Authorization": "Bearer two"}
        assert client.get("/v1/engines").status_code == 401
        assert client.get("/health/ready").status_code == 200
        data = Path("tests/fixtures/production_namespaced.yarc").read_bytes()
        uploaded = client.post("/v1/artifacts", content=data, headers=a)
        assert uploaded.status_code == 201
        artifact = uploaded.json()["id"]
        other_upload = client.post("/v1/artifacts", content=data, headers=b)
        assert other_upload.status_code == 201
        other_artifact = other_upload.json()["id"]
        assert other_artifact != artifact
        assert objects.namespace(tenant) != objects.namespace(other)
        assert client.get("/v1/artifacts/" + artifact, headers=b).status_code == 404
        payload = {"artifact_id": artifact}
        hdr = {**a, "Idempotency-Key": "same"}
        job = client.post("/v1/analyses", json=payload, headers=hdr)
        assert job.status_code == 202, job.text
        ident = job.json()["id"]
        assert client.post("/v1/analyses", json=payload, headers=hdr).json()["id"] == ident
        assert client.get("/v1/analyses/" + ident, headers=b).status_code == 404
        assert client.get("/v1/analyses/" + ident + "/results", headers=a).status_code == 409
        assert process_one(queue, objects, tmp_path / "work")
        result = client.get("/v1/analyses/" + ident + "/results", headers=a)
        assert result.status_code == 200, result.text
        assert result.json()["recoveries"][0]["status"] == "RECONSTRUCTED"
        assert client.get("/v1/analyses/" + ident + "/source", headers=a).status_code == 200
        assert client.get("/v1/analyses/" + ident + "/verification", headers=a).status_code == 200
        assert "COMPLETED" in client.get("/metrics", headers=a).text
        assert client.get("/v1/openapi.json", headers=a).status_code == 200
        assert (
            client.post(
                "/v1/analyses",
                json={**payload, "verify": "exact"},
                headers={**a, "Idempotency-Key": "exact"},
            ).status_code
            == 409
        )
        assert (
            client.post(
                "/v1/analyses", json={**payload, "server_path": "/etc/passwd"}, headers=hdr
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/v1/artifacts", content=b"123", headers={**a, "Content-Length": "999999999"}
            ).status_code
            == 413
        )
        assert client.delete("/v1/artifacts/" + artifact, headers=b).status_code == 404
        assert client.delete("/v1/artifacts/" + artifact, headers=a).status_code == 204
        assert client.get("/v1/artifacts/" + artifact, headers=a).status_code == 404
        assert client.get("/v1/artifacts/" + other_artifact, headers=b).status_code == 200
        assert client.delete("/v1/artifacts/" + other_artifact, headers=b).status_code == 204


def test_idempotency_conflict(queue: Queue, tenant: str) -> None:
    a = queue.add_artifact(tenant, "a" * 64, 3, "a" * 64)
    queue.submit(tenant, a["id"], "key", "cfg", "none")
    with pytest.raises(Conflict):
        queue.submit(tenant, a["id"], "key", "other", "none")
    with queue.connection() as c:
        c.execute("UPDATE jobs SET status='CANCELLED' WHERE tenant=%s", (tenant,))


def test_storage_failure_retries(queue: Queue, tenant: str, tmp_path: Path) -> None:
    job = make_job(queue, tenant)
    assert process_one(queue, Objects(tmp_path / "missing"), tmp_path / "work")
    record = queue.job(tenant, job["id"])
    assert record and record["status"] == "QUEUED" and record["attempts"] == 1
    queue.cancel(tenant, job["id"])


def test_rate_limit_and_sensitive_content_redaction(
    queue: Queue, tenant: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    objects = Objects(tmp_path / "objects")
    token = hashlib.sha256(b"rate-token").hexdigest()
    app = create_app(queue, objects, {tenant: token})
    with queue.connection() as connection:
        connection.execute(
            "UPDATE tenants SET max_requests=1,rate_count=0,rate_window=now()-interval '2 minutes' "
            "WHERE id=%s",
            (tenant,),
        )
    with TestClient(app) as client:
        headers = {"Authorization": "Bearer rate-token"}
        assert client.get("/v1/engines", headers=headers).status_code == 200
        assert client.get("/v1/engines", headers=headers).status_code == 429
    with queue.connection() as connection:
        connection.execute(
            "UPDATE tenants SET max_requests=120,rate_count=0,"
            "rate_window=now()-interval '2 minutes' WHERE id=%s",
            (tenant,),
        )
    secret = b"PRIVATE-RULE-CONTENT-DO-NOT-LOG"
    key = objects.put(tenant, secret)
    artifact = queue.add_artifact(tenant, digest(secret), len(secret), key)
    configuration = digest((engine_fingerprint() + Policy().fingerprint()).encode())
    job = queue.submit(tenant, artifact["id"], "redaction", configuration, "none")
    assert process_one(queue, objects, tmp_path / "redaction-work")
    captured = capsys.readouterr()
    assert secret.decode() not in captured.out + captured.err
    result = queue.job(tenant, job["id"])
    assert result and result["status"] == "COMPLETED"


def test_tenant_scoped_deletion_and_active_job_fence(
    queue: Queue, tenant: str, tmp_path: Path
) -> None:
    objects = Objects(tmp_path / "objects")
    data = b"tenant-private"
    key = objects.put(tenant, data)
    artifact = queue.add_artifact(tenant, digest(data), len(data), key)
    job = queue.submit(
        tenant,
        artifact["id"],
        str(uuid.uuid4()),
        digest((engine_fingerprint() + Policy().fingerprint()).encode()),
        "none",
    )
    with pytest.raises(Conflict):
        queue.delete_artifact(tenant, artifact["id"], lambda value: objects.delete(tenant, value))
    queue.cancel(tenant, job["id"])
    other = tenant + "-other-delete"
    queue.ensure_tenant(other)
    assert not queue.delete_artifact(other, artifact["id"], lambda value: None)
    assert queue.delete_artifact(
        tenant, artifact["id"], lambda value: objects.delete(tenant, value)
    )
    assert queue.artifact(tenant, artifact["id"]) is None
    with pytest.raises(FileNotFoundError):
        objects.get(tenant, key)


def test_retention_sweep_deletes_only_expired_inactive_artifacts(
    queue: Queue, tenant: str, tmp_path: Path
) -> None:
    objects = Objects(tmp_path / "objects")
    data = b"retention-private"
    key = objects.put(tenant, data)
    artifact = queue.add_artifact(tenant, digest(data), len(data), key)
    with queue.connection() as connection:
        connection.execute(
            "UPDATE artifacts SET retention_until=now()-interval '1 second' WHERE id=%s",
            (artifact["id"],),
        )
    job = queue.submit(tenant, artifact["id"], "retention", "configuration", "none")
    assert queue.purge_expired(objects.delete) == 0
    assert queue.artifact(tenant, artifact["id"]) is not None
    queue.cancel(tenant, job["id"])
    assert queue.purge_expired(objects.delete) == 1
    assert queue.artifact(tenant, artifact["id"]) is None
    with pytest.raises(FileNotFoundError):
        objects.get(tenant, key)
    with queue.connection() as connection:
        event = connection.execute(
            "SELECT event FROM audit_events WHERE tenant=%s AND subject=%s "
            "ORDER BY id DESC LIMIT 1",
            (tenant, artifact["id"]),
        ).fetchone()
    assert event and event["event"] == "retention_deleted"


def test_exact_jobs_require_separate_pool_and_fail_closed_without_runsc(
    queue: Queue, tenant: str, tmp_path: Path
) -> None:
    objects = Objects(tmp_path / "objects")
    app = create_app(
        queue,
        objects,
        {tenant: hashlib.sha256(b"exact-token").hexdigest()},
        native_verification=True,
    )
    headers = {"Authorization": "Bearer exact-token"}
    with TestClient(app) as client:
        data = Path("tests/fixtures/production_namespaced.yarc").read_bytes()
        artifact = client.post("/v1/artifacts", content=data, headers=headers).json()["id"]
        submitted = client.post(
            "/v1/analyses",
            json={"artifact_id": artifact, "verify": "exact"},
            headers={**headers, "Idempotency-Key": "exact-pool"},
        )
        assert submitted.status_code == 202
        assert not process_one(queue, objects, tmp_path / "ordinary", accepted_verify="none")
        assert process_one(queue, objects, tmp_path / "exact", accepted_verify="exact")
        result = client.get(
            "/v1/analyses/" + submitted.json()["id"] + "/results", headers=headers
        ).json()
        assert result["recoveries"][0]["verification"]["status"] == "ISOLATION_UNAVAILABLE"
        assert result["recoveries"][0]["verification"]["error_category"] != "AVAILABLE"
