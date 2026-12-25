# REST API and Python SDK

Every `/v1` and `/metrics` operation requires `Authorization: Bearer TOKEN`.
Health probes and the static login console are public on the loopback interface.
Tokens are provisioned administratively as tenant-to-SHA-256 mappings. There is
no unauthenticated analysis mode, arbitrary server path, or remote URL fetch.

`POST /v1/artifacts` accepts a raw `application/octet-stream` body, bounded to
32 MiB under the default server policy. It returns an opaque artifact UUID.
`POST /v1/analyses` accepts `{"artifact_id":"UUID","verify":"none"}` and a
required `Idempotency-Key` header. It returns 202 with a durable job UUID.
An identical key/request returns the same job; a conflicting request returns 409.

`POST /v1/batches` accepts `{"artifacts":["UUID",...],"verify":"none"}` (1–50
items) and an idempotency key. Results identify per-item submission failures.
`GET /v1/analyses?limit=50&offset=0` lists only the authenticated tenant's jobs.
Limits are bounded to 100 and offsets to 10,000.

For a job UUID, `/v1/analyses/UUID` returns status; suffix `/results` returns the
full analysis; `/source` returns a namespace-aware complete-source bundle;
`/verification` returns performed-check evidence; `POST .../cancel` requests
cancellation. Absent/cross-tenant objects return 404. Unfinished results return
409. The source endpoint also refuses partial/negative analyses.

`GET /v1/artifacts/UUID` returns owned metadata. `DELETE /v1/artifacts/UUID`
deletes a tenant-owned artifact and terminal results, refuses active jobs, removes
unreferenced tenant objects, decrements quota usage, and retains a content-free
audit event. `/v1/engines` describes backends,
`/v1/openapi.json` supplies the actual OpenAPI schema, `/health/live` checks process
liveness, and `/health/ready` checks schema plus an object-store write/read probe.
`/metrics` returns tenant-scoped Prometheus-compatible bounded-status job gauges.

Authentication failures are 401, resource quotas 429, oversized requests 413,
invalid bodies 422, and unavailable database infrastructure 503. Responses include
request IDs and no-store headers. Content is never placed in metric labels.
The default tenant caps are 120 requests/minute, 1 GiB cumulative uploads and
100 pending jobs. Administrators can set the PostgreSQL tenant limits. Tokens,
policies, priorities and limits are not mutable by API clients.

## SDK example

```python
from pathlib import Path
from yaradec.sdk import YaraDecClient

client = YaraDecClient("http://127.0.0.1:8745", Path("build/phase10/api-token").read_text())
job = client.submit("tests/fixtures/production_namespaced.yarc")
result = client.wait(job.id, timeout=120)
for bundle in result.source_bundles:
    print(bundle["status"], bundle["sources"], bundle["manifest"])
```

`result.recovered_source` is available only for one fully reconstructed artifact
in the default namespace; otherwise use `source_bundles`. Methods also include
`upload`, `analyze`, `batch`, `status`, `result`, `source`, `verification`, `cancel`.
Read and idempotent-job transport retries are bounded. Uploads are not blindly
retried, since an interrupted response could otherwise duplicate ingestion events.
`delete(artifact_id)` removes an owned artifact and terminal results. Pass `ca_file`
to `YaraDecClient` for an organization-approved private TLS issuer; certificate
verification remains enabled. `wait` stops on a terminal status or polling deadline;
an in-flight HTTP request
is additionally bounded by the client's configured transport timeout.

The SDK currently reads each file into bounded memory (32 MiB), while the REST
endpoint accepts streamed uploads. Large-file resumable multipart upload is not
implemented. `verify="exact"` is rejected by default. An administrator may admit
it only after attesting the separate Linux `runsc` pool. Ordinary workers never
claim exact jobs; the isolated coordinator receives only one artifact and bounded
generated samples, not API, database or object-store credentials. Unavailable or
failed isolation is reported explicitly and never falls back to a different native
compiler/runtime or in-process loading. An accepted exact result also carries the
validated `yaradec.sandbox-attestation/v1` record identifying the actual runtime,
host kernel, immutable image, YARA build, policy digest, cgroups, restrictions and
12-test suite. Attestations older than 30 days, with limitations, or with any
non-PASS isolation test are rejected.
