# YaraDec production architecture, version 0.2.0

This release adds an operational local service around the Phase 9 deterministic
engine. It is not a claim of production readiness for hostile multi-tenant use.
The core parser, symbolic executor, pattern recovery and historical exact oracle
are retained. No production path uses models, remote inference or training.

## Data flow

CLI / SDK / authenticated REST upload → immutable tenant-scoped input → durable
PostgreSQL job → disposable static analysis process → discovery and extraction
lineage → existing recovery engine → namespace bundle / IR / disassembly →
content-addressed result → API / export / researcher console.

The API handles bounded raw-byte uploads, metadata and job requests. It does not
run decompilation or load libyara. The service worker coordinates storage and
leases; the child process receives a sanitized environment and an isolated work
directory, not database or object-store credentials. Native third-party
verification remains disabled until a stronger sandbox passes its own audit.

## Modules and contracts

- `production.discovery.detect_artifacts(stream, policy)` inspects bounded data
  statically and reports candidate status, offset, length, confidence and evidence.
- `production.recovery.recover_artifact(bytes, backend, recovery_policy)` adapts
  `pipeline.recover_bytes` without duplicating its interpretation logic. Direct
  callers must supply process isolation; `runner.analyze_file` supplies it.
- `production.runner` supervises a fresh process per item, with bounded concurrent
  work, content locks, atomic persistence and resume. Thread coordinators wait on
  CPU-bound child processes; recovery itself runs in separate processes.
- `service.queue` uses PostgreSQL transactions, row locks and SKIP LOCKED. Unique
  attempt tokens fence completion and heartbeat operations. Execution is
  at-least-once. Idempotency keys bind tenant, artifact and engine configuration.
- `service.objects` provides private filesystem or S3-compatible content storage.
  Hashes never become public cross-tenant lookup keys. API artifact IDs are UUIDs.
- `sdk.YaraDecClient` is a lightweight typed standard-library HTTP client.
- `verification.independent_scalar` implements a small independent finite-input
  scalar condition evaluator, without the main decoder or symbolic executor.

Public JSON records use `yaradec.production/v1` and `yaradec.analysis/v1`.
Schemas are in `schemas/`; regenerate with `scripts/phase10_schemas.py`.
Unknown schema versions must not be silently treated as v1.

## Boundaries and limits

A signature is a candidate, not proof of compiled rules. Supported classification
requires canonical section extents, bounded relocations and targets, consistent
summary/record counts, unique relocation sites and condition termination.
Compiler identity is unknown unless externally attested: arena 21 is not a
unique compiler release identifier.

Embedded extraction accepts only an entire container-declared file-backed
section, segment or PE resource extent starting with the header. Trailing padding
is never trimmed until parsing works. Interior or overlay signatures without an
independently justified length produce `AMBIGUOUS_ARTIFACT_BOUNDARY`. The arena
relocation stream is not self-terminating, so indiscriminate carving is unsound.

Archives are read in bounded memory and never extracted by pathname. Entry names,
links, special files, encryption, expansion, nesting, counts and deadlines are
checked. Whole inputs are capped (32 MiB default, 128 MiB large-input profile);
this implementation does not claim unbounded streaming of arbitrarily large
containers. The underlying compiled-arena ceiling remains 32 MiB.

Source is grouped by namespace, with a compilation manifest. Partial sources are
labeled PARTIAL and cannot be exported through the complete-source endpoint.
External variable names/types are recorded; required values must be supplied.
No namespace flattening or compiler-release inference occurs.

## Scaling and remaining architectural work

Local processes and Compose worker replicas can scale independently of the API.
The queue prefers tenants with fewer running leases, then priority and FIFO.
This is a scheduling heuristic, not a proven fairness guarantee. Each worker
currently performs discovery and recovery in one supervised child. Dedicated
extraction, inverse-search and native-verification pools, hard aggregate upload
admission, role-separated database credentials/RLS, retention/GC and distributed
result reuse remain work. The current service caches only within local batches;
its durable object store deduplicates content within each tenant.

Do not create a public endpoint, Helm rollout or enterprise capacity claim from
this release's local tests. See THREAT_MODEL.md and PHASE10_REPORT.md.
