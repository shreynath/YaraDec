# Operations and incident recovery

Operate on an owned machine; keep the API loopback-only or behind a private VPN.
Review PHASE12_REPORT.md and PRIVATE_BETA_DEPLOYMENT.md for executed evidence and
open blockers before sharing access with researchers.

## Job lifecycle and failure handling

QUEUED → RUNNING → COMPLETED, CANCELLED, EXPIRED or DEAD_LETTER. A job's deadline
is one hour. A claim takes a 30-second lease with a unique attempt token;
heartbeats renew it every three seconds. Dead workers leave reclaimable leases.
Stale owners cannot renew or commit. The queue caps attempts at three and delays
transient retries by squared attempt count, capped at 60 seconds. Unsupported,
negative and resource-limited analyses are completed reports, not endless retries.
Infrastructure failures retry; exhausted attempts reach DEAD_LETTER.

Cancellation is durable immediately. A running child is stopped after its
coordinator observes the lost lease (normally within three seconds). SIGTERM
stops claiming work, marks shutdown and kills the bounded child; the unfinished
lease expires for another worker. A process killed after object persistence but
before metadata commit can leave an unreferenced immutable object. Retrying does
not create two accepted results for a job. Orphan-object garbage collection is
not implemented; account for it when sizing disk and retention.

## Observability

Worker logs are JSON with job ID, elapsed time, lease-loss flag and sanitized
exception category. HTTP access logs are disabled to avoid accidental data capture.
`X-Request-ID` identifies HTTP responses; job IDs correlate queue and worker work.
`/metrics` requires a token and exposes current tenant-scoped job gauges with a
bounded status label. Sources, filenames and rule identifiers are never labels.

Readiness checks PostgreSQL schema and object-store write/read access. Liveness
checks the API process only. A healthy HTTP process is not evidence that workers
are consuming jobs; alert separately on persistent QUEUED jobs and DEAD_LETTER.
Full per-stage Prometheus histograms, long-term dashboards and OpenTelemetry
export are not configured. Executed benchmark scripts record stage measurements
separately. Do not claim those unimplemented telemetry features are available.

Example operator alerts: queue count rising for ten minutes; DEAD_LETTER nonzero;
readiness failing for one minute; no completed jobs while work is queued;
worker OOM/restart; disk usage approaching configured capacity. Avoid high-cardinality
labels in later monitoring integrations.

## Credentials and storage

Credentials are generated once by `phase10_setup_local.py`, under a host 0700
directory. Do not print, commit or attach `deployment.env`, `api-token`, or
`s3-credentials.json` to bug reports. PostgreSQL and S3 credentials are trusted
coordinator credentials; they are omitted from analysis subprocess environments.
The current server does not yet have per-component IAM, PostgreSQL RLS or SSO.
Schema 3 records a configurable retention deadline and ordinary workers run a
bounded expiry sweep at least once per minute while healthy. The sweep uses the
same tenant/reference fencing as explicit deletion and retains only a content-free
`retention_deleted` audit event. A live smoke deleted an expired controlled
artifact in 1.10 seconds. This is not an orphan-object collector; that explicit
limitation remains.

Back up the database and object volume as one operational unit. Validate restore
on an isolated owned deployment. Do not run global Docker prune commands or remove
unrelated images/volumes. No automatic artifact upload is used for diagnostics.

## Troubleshooting

- `ISOLATION_UNAVAILABLE`: untrusted exact native verification is intentionally
  closed. Do not substitute `yara-python` or bypass it with the research CLI.
- `AMBIGUOUS_ARTIFACT_BOUNDARY`: obtain a legitimate export or documented exact
  resource extent; do not trim bytes until parsing succeeds.
- `UNSUPPORTED_CONTAINER`: consult SUPPORTED_FORMATS.md. Encrypted containers need
  an authorized decoded export; this product does not defeat access controls.
- `RESOURCE_LIMIT_EXCEEDED`: inspect the fixed policy and measured resource needs.
  Administrators can select another supported profile for local work. The parser's
  arena ceiling cannot be increased by an untrusted API request.
- `INPUT_REJECTED`: check size, existence and regular-file status. Symlinks and
  devices are rejected.
- `DEAD_LETTER`: examine sanitized worker error category and dependency health;
  resolve infrastructure before creating a replacement job with a new idempotency key.
- 429: request, pending-job or cumulative-upload quota. Limits are administrator
  settings in PostgreSQL; users cannot override them in JSON.

## Beta intake

Before inviting collaborators, close the applicable sandbox and authorization
blockers. Admit artifacts only through `scripts/phase12_intake.py` with the strict
`schemas/independent-intake-v2.json` manifest and the procedure in
PHASE12_EXTERNAL_INTAKE_KIT.md. Preserve rejected attempts, withhold committed
ground truth until evaluation completes, and reveal it only to the independent
evaluator.
Never auto-upload an artifact or publish recovered rules.
