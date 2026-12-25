"""At-least-once PostgreSQL queue with expiring leases and fenced commits."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row


class Conflict(ValueError):
    pass


class Quota(ValueError):
    pass


class Queue:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    def connection(self) -> psycopg.Connection[dict[str, Any]]:
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def migrate(self) -> None:
        with self.connection() as c:
            c.execute("SELECT pg_advisory_xact_lock(45810)")
            for migration in sorted(Path(__file__).parent.glob("[0-9][0-9][0-9]_*.sql")):
                c.execute(migration.read_text())

    def ensure_tenant(self, tenant: str) -> None:
        with self.connection() as c:
            c.execute("INSERT INTO tenants(id) VALUES(%s) ON CONFLICT DO NOTHING", (tenant,))

    def rate_limit(self, tenant: str) -> None:
        with self.connection() as c:
            row = c.execute(
                """UPDATE tenants SET
                rate_count=CASE WHEN rate_window < now()-interval '1 minute'
                    THEN 1 ELSE rate_count+1 END,
                rate_window=CASE WHEN rate_window < now()-interval '1 minute'
                    THEN now() ELSE rate_window END
                WHERE id=%s AND (rate_count < max_requests
                    OR rate_window < now()-interval '1 minute')
                RETURNING id""",
                (tenant,),
            ).fetchone()
            if row is None:
                raise Quota("request rate exceeded")

    def add_artifact(
        self, tenant: str, sha: str, size: int, key: str, persist: Callable[[], str] | None = None
    ) -> dict[str, Any]:
        ident = uuid.uuid4()
        with self.connection() as c:
            reserved = c.execute(
                """UPDATE tenants SET uploaded_bytes=uploaded_bytes+%s
                WHERE id=%s AND uploaded_bytes+%s <= max_bytes RETURNING id""",
                (size, tenant, size),
            ).fetchone()
            if reserved is None:
                raise Quota("storage quota exceeded")
            if persist is not None and persist() != key:
                raise OSError("storage returned wrong content hash")
            row = c.execute(
                """INSERT INTO artifacts(id,tenant,sha256,object_key,size,retention_until)
                SELECT %s,%s,%s,%s,%s,now()+make_interval(days=>retention_days)
                FROM tenants WHERE id=%s RETURNING *""",
                (ident, tenant, sha, key, size, tenant),
            ).fetchone()
            c.execute(
                "INSERT INTO audit_events(tenant,event,subject) VALUES(%s,'uploaded',%s)",
                (tenant, ident),
            )
        assert row is not None
        return row

    def artifact(self, tenant: str, ident: uuid.UUID) -> dict[str, Any] | None:
        with self.connection() as c:
            return c.execute(
                "SELECT * FROM artifacts WHERE tenant=%s AND id=%s", (tenant, ident)
            ).fetchone()

    def delete_artifact(
        self,
        tenant: str,
        ident: uuid.UUID,
        delete_object: Callable[[str], None],
        event: str = "deleted",
    ) -> bool:
        """Delete one tenant's artifact/results while retaining a content-free audit event."""
        if event not in {"deleted", "retention_deleted"}:
            raise ValueError("unsupported deletion audit event")
        with self.connection() as c:
            tenant_row = c.execute(
                "SELECT id FROM tenants WHERE id=%s FOR UPDATE", (tenant,)
            ).fetchone()
            row = c.execute(
                "SELECT * FROM artifacts WHERE tenant=%s AND id=%s FOR UPDATE", (tenant, ident)
            ).fetchone()
            if tenant_row is None or row is None:
                return False
            active = c.execute(
                "SELECT 1 FROM jobs WHERE tenant=%s AND artifact_id=%s "
                "AND status IN ('QUEUED','RUNNING') LIMIT 1",
                (tenant, ident),
            ).fetchone()
            if active:
                raise Conflict("active analysis prevents artifact deletion")
            keys = [row["object_key"]]
            keys.extend(
                item["result_key"]
                for item in c.execute(
                    "SELECT result_key FROM jobs WHERE tenant=%s AND artifact_id=%s "
                    "AND result_key IS NOT NULL",
                    (tenant, ident),
                ).fetchall()
            )
            c.execute("DELETE FROM jobs WHERE tenant=%s AND artifact_id=%s", (tenant, ident))
            c.execute("DELETE FROM artifacts WHERE tenant=%s AND id=%s", (tenant, ident))
            c.execute(
                "UPDATE tenants SET uploaded_bytes=greatest(0,uploaded_bytes-%s) WHERE id=%s",
                (row["size"], tenant),
            )
            c.execute(
                "INSERT INTO audit_events(tenant,event,subject) VALUES(%s,%s,%s)",
                (tenant, event, ident),
            )
            for key in set(keys):
                referenced = c.execute(
                    "SELECT 1 FROM artifacts WHERE tenant=%s AND object_key=%s UNION ALL "
                    "SELECT 1 FROM jobs WHERE tenant=%s AND result_key=%s LIMIT 1",
                    (tenant, key, tenant, key),
                ).fetchone()
                if referenced is None:
                    delete_object(key)
            return True

    def purge_expired(self, delete_object: Callable[[str, str], None], limit: int = 100) -> int:
        """Delete expired inactive artifacts using the same tenant/reference fencing."""
        if limit < 1 or limit > 1000:
            raise ValueError("retention purge limit must be 1..1000")
        with self.connection() as c:
            rows = c.execute(
                """SELECT a.tenant,a.id FROM artifacts a
                WHERE a.retention_until<=now() AND NOT EXISTS (
                    SELECT 1 FROM jobs j WHERE j.tenant=a.tenant AND j.artifact_id=a.id
                    AND j.status IN ('QUEUED','RUNNING'))
                ORDER BY a.retention_until,a.id LIMIT %s""",
                (limit,),
            ).fetchall()
        deleted = 0
        for row in rows:
            tenant = str(row["tenant"])

            def remove(key: str) -> None:
                delete_object(tenant, key)

            try:
                removed = self.delete_artifact(
                    tenant,
                    row["id"],
                    remove,
                    event="retention_deleted",
                )
            except Conflict:
                removed = False
            deleted += int(removed)
        return deleted

    def submit(
        self, tenant: str, artifact: uuid.UUID, idem: str, configuration: str, verify: str
    ) -> dict[str, Any]:
        with self.connection() as c:
            t = c.execute("SELECT * FROM tenants WHERE id=%s FOR UPDATE", (tenant,)).fetchone()
            old = c.execute(
                "SELECT * FROM jobs WHERE tenant=%s AND idempotency_key=%s", (tenant, idem)
            ).fetchone()
            if old:
                if (
                    old["artifact_id"] != artifact
                    or old["configuration"] != configuration
                    or old["verify"] != verify
                ):
                    raise Conflict("idempotency key reused with different request")
                return old
            if (
                c.execute(
                    "SELECT id FROM artifacts WHERE id=%s AND tenant=%s", (artifact, tenant)
                ).fetchone()
                is None
            ):
                raise KeyError("artifact not found")
            count = c.execute(
                "SELECT count(*) AS n FROM jobs WHERE tenant=%s AND status IN ('QUEUED','RUNNING')",
                (tenant,),
            ).fetchone()
            assert count is not None and t is not None
            if count["n"] >= t["max_pending"]:
                raise Quota("pending job quota exceeded")
            ident = uuid.uuid4()
            row = c.execute(
                """INSERT INTO jobs(id,tenant,artifact_id,idempotency_key,configuration,verify)
                VALUES(%s,%s,%s,%s,%s,%s) RETURNING *""",
                (ident, tenant, artifact, idem, configuration, verify),
            ).fetchone()
            c.execute(
                "INSERT INTO audit_events(tenant,event,subject) VALUES(%s,'submitted',%s)",
                (tenant, ident),
            )
            assert row is not None
            return row

    def sweep(self) -> None:
        with self.connection() as c:
            c.execute("""UPDATE jobs SET status='DEAD_LETTER', error_category='RETRIES_EXHAUSTED',
                updated_at=now(),lease_owner=NULL,lease_until=NULL
                WHERE status IN ('RUNNING','QUEUED') AND attempts>=max_attempts
                AND (status='QUEUED' OR lease_until<now())""")
            c.execute("""UPDATE jobs SET status='EXPIRED',
                error_category='DEADLINE',updated_at=now(),
                lease_owner=NULL,lease_until=NULL WHERE status IN ('RUNNING','QUEUED')
                AND deadline<now()""")

    def claim(
        self, owner: str, lease_seconds: int = 30, verify: str | None = None
    ) -> dict[str, Any] | None:
        self.sweep()
        with self.connection() as c:
            # Prefer tenants with fewer running jobs, then priority and FIFO.
            row = c.execute("""SELECT j.id FROM jobs j
                WHERE (%s::text IS NULL OR j.verify=%s::text) AND
                      ((j.status='QUEUED' AND j.available_at<=now()) OR
                       (j.status='RUNNING' AND j.lease_until<now()))
                  AND j.deadline>now() AND j.attempts<j.max_attempts
                ORDER BY (SELECT count(*) FROM jobs r WHERE r.tenant=j.tenant
                          AND r.status='RUNNING' AND r.lease_until>now()),
                         j.priority DESC,j.created_at
                FOR UPDATE OF j SKIP LOCKED LIMIT 1""",
                (verify, verify),
            ).fetchone()
            if row is None:
                return None
            return c.execute(
                """UPDATE jobs SET status='RUNNING',lease_owner=%s,
                lease_until=now()+make_interval(secs=>%s),attempts=attempts+1,updated_at=now()
                WHERE id=%s RETURNING *""",
                (owner, lease_seconds, row["id"]),
            ).fetchone()

    def heartbeat(self, ident: uuid.UUID, owner: str, lease_seconds: int = 30) -> bool:
        with self.connection() as c:
            return (
                c.execute(
                    """UPDATE jobs SET lease_until=now()+make_interval(secs=>%s),updated_at=now()
                WHERE id=%s AND lease_owner=%s
                AND status='RUNNING'
                AND lease_until>now() AND deadline>now() RETURNING id""",
                    (lease_seconds, ident, owner),
                ).fetchone()
                is not None
            )

    def finish(self, ident: uuid.UUID, owner: str, result_key: str) -> bool:
        with self.connection() as c:
            row = c.execute(
                """UPDATE jobs SET status='COMPLETED',result_key=%s,updated_at=now(),
                lease_owner=NULL,lease_until=NULL WHERE id=%s AND lease_owner=%s
                AND status='RUNNING'
                AND lease_until>now() AND deadline>now() RETURNING tenant""",
                (result_key, ident, owner),
            ).fetchone()
            if row:
                c.execute(
                    "INSERT INTO audit_events(tenant,event,subject) VALUES(%s,'completed',%s)",
                    (row["tenant"], ident),
                )
            return row is not None

    def fail(self, ident: uuid.UUID, owner: str, category: str, transient: bool) -> None:
        with self.connection() as c:
            c.execute(
                """UPDATE jobs SET status=CASE WHEN %s AND attempts<max_attempts
                THEN 'QUEUED' ELSE 'DEAD_LETTER' END,error_category=%s,
                available_at=now()+make_interval(secs=>least(60,attempts*attempts)),
                lease_owner=NULL,lease_until=NULL,updated_at=now()
                WHERE id=%s AND lease_owner=%s
                AND status='RUNNING' AND lease_until>now()""",
                (transient, category, ident, owner),
            )

    def job(self, tenant: str, ident: uuid.UUID) -> dict[str, Any] | None:
        with self.connection() as c:
            return c.execute(
                "SELECT * FROM jobs WHERE tenant=%s AND id=%s", (tenant, ident)
            ).fetchone()

    def cancel(self, tenant: str, ident: uuid.UUID) -> bool:
        with self.connection() as c:
            row = c.execute(
                """UPDATE jobs SET status='CANCELLED',updated_at=now(),
                lease_owner=NULL,lease_until=NULL WHERE tenant=%s AND id=%s
                AND status IN ('QUEUED','RUNNING') RETURNING id""",
                (tenant, ident),
            ).fetchone()
            return row is not None

    def list_jobs(self, tenant: str, limit: int, offset: int) -> list[dict[str, Any]]:
        with self.connection() as c:
            return c.execute(
                "SELECT * FROM jobs WHERE tenant=%s ORDER BY created_at DESC,id LIMIT %s OFFSET %s",
                (tenant, limit, offset),
            ).fetchall()

    def metrics(self, tenant: str) -> list[dict[str, Any]]:
        with self.connection() as c:
            return c.execute(
                "SELECT status,count(*) AS count FROM jobs WHERE tenant=%s GROUP BY status",
                (tenant,),
            ).fetchall()
