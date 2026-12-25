# Private-beta incident response

Security incidents include cross-tenant access, credential or recovered-source
exposure, failed deletion, sandbox policy/attestation mismatch, a scanner escaping
its expected boundary, incorrect `VERIFIED` status, silent job loss or corrupted
backup/restore.

1. Stop new admission. Disable exact verification first; if tenant isolation may be
   affected, remove private ingress while retaining database/object volumes.
2. Preserve content-free request, job, tenant, image, attestation and audit IDs plus
   timestamps. Do not copy artifact contents into tickets, chat, logs or telemetry.
3. Rotate affected tokens/secrets, isolate the verifier host, and preserve relevant
   host/runtime logs with restricted access. Never run a suspicious scanner payload
   outside the reviewed sandbox to reproduce an event.
4. Determine scope using tenant-qualified database queries and object namespaces.
   Treat inability to prove isolation as potential exposure; do not infer safety from
   a successful health check.
5. Notify approved organizational contacts through the channel agreed before the
   pilot. Do not contact contributors automatically or make public claims.
6. Correct the cause, add a regression or isolation test, restore into disposable
   resources, verify deletion/retention, and rerun the full acceptance suite.
7. Resume only after a written review. Kernel, runtime, image, sandbox policy or
   isolation-suite changes invalidate the prior attestation and require a new one.

Record what happened, affected tenants, evidence limits, containment time, recovery
time, incorrect claims if any, and follow-up owners. Preserve failed attempts and
update readiness downward when evidence no longer supports the previous level.
