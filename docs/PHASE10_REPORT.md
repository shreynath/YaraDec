# Phase 10 implementation and evidence report

Date: 2026-11-22. Release candidate: 0.2.0. This implementation is **development
ready and ready for bounded local static-analysis deployment**. It is **not private
beta ready, single-server production ready, or distributed deployment ready**.
Phase 10 as a whole is incomplete. Mandatory native isolation and independently
acquired artifact evaluation remain unmet. The local service is real and tested;
those tests do not close the outstanding production gates.

## Implemented capabilities

The original deterministic recovery engine remains intact. New production modules
provide bounded file intake, structural format identification, archive and
executable extraction, namespace-preserving source bundles, immutable SHA-256
storage, a fresh resource-limited process per analysis, completion-order JSONL
batches, deduplication, resume, and versioned public schemas. No language model or
GPU is required or called.

The authoritative backend remains classic YARA 4.5.8, arena 21, little-endian
64-bit structures. Arena version does not identify the original compiler release.
Unknown compiler identity is reported as unknown. Selected 4.4.0 and 4.5.4 fixtures
were built from pinned upstream commits and structurally compared; one successful
fixture per release does not establish full backend compatibility. Their recovered
canonical source differs in formatting from input source (`source_equal: false`),
which alone is neither semantic failure nor proof of equivalence. YARA-X and older
families are not recovery backends.

Supported containers are bounded ZIP, TAR and GZIP, PE file-backed sections and
resources, ELF file-backed sections/load segments, and thin Mach-O sections.
ZIP-based packages work only to the extent of supported archive members. Fat
Mach-O, encrypted archives, ZIP64/multidisk, sparse/special TAR entries and
unsupported packaging remain rejected. Unbounded overlay/interior signatures are
ambiguous; the extractor never guesses the relocation-stream end. Entire inputs
and members are read only within policy caps; genuinely large streaming-container
support remains incomplete. See SUPPORTED_FORMATS.md for exact boundaries.

Public interfaces include detect/extract/analyze/batch/report/export/versions plus
existing research CLI commands, a typed standard-library Python SDK, authenticated
FastAPI `/v1` endpoints and a minimal researcher console. The console lists and
cancels jobs, submits file batches and exposes lineage, source, disassembly,
limitations and downloadable JSON through the documented API. Browser job-list,
result display and JSON download were exercised; HTTP/SDK exercised upload.

PostgreSQL stores tenant metadata and a leased durable queue; filesystem or
S3-compatible storage holds immutable content and results. Retries are bounded,
claims use transactional row locking, lease-owner fencing prevents stale completion,
and terminal invalid inputs are not endlessly retried. Processing is at least once,
not exactly once. Shared-storage coordinators can be replicated; separate stage
pools and multi-host orchestration have not been implemented or validated.

## Real artifact acquisition and detector evaluation

**Independently acquired compiled artifacts admitted: 0.** No recovery or recall
claim is made for that cohort. Searches found an apparently pre-existing compiled
file in SCChien/yara-malware-detector, but authorization/licensing was unresolved
and its reported size exceeded the core ceiling. It was not downloaded or used.
Other inspected repository trees did not contain the proposed compiled artifacts.
No collaborator supplied an authorized binary in this session.

A provenance-checked JSONL intake harness accepts authorized paths, SHA-256,
collection dates, source, authorization, redistribution conditions and ground-truth
availability. It produces source-known/source-unavailable evaluation records
without requiring source for recovery. REAL_WORLD_EVALUATION.md documents the
acquisition evidence and reporting workflow. No proprietary rules were redistributed.

The negative evaluation contained 1,740 controlled/random or local legitimate
inputs: no supported-artifact false positives. Outcomes were 1,479 absent, 100
ambiguous and 161 unsupported. Four controlled PE/ELF/Mach-O/ZIP positive wrappers
were extracted correctly. These wrappers and tests are not an independently
prepared blinded positive cohort. Real-world precision/recall therefore remains
unestablished, even though controlled detection checks pass.

## Scale and resource measurements

The unique-file workload reconstructed **974/974** existing source-derived holdout
artifacts with two workers in **46.910 s (20.76/s)**. Service p50/p95/p99 was
**64.29/124.29/288.67 ms**, maximum worker RSS **112.31 MiB**. Warm reuse produced
974 cache hits in **2.624 s (371.23/s)**. Maximum tested local worker count was eight;
the conservative default is two on this 14-CPU, 24-GiB Apple arm64 host.

Real HTTP tests uploaded 100 small repeated files at 179.29/s, completed 1,100
repeated-artifact jobs without job failures, and served 10,000 status reads at
186.00/s with p50/p95/p99 19.03/40.18/49.15 ms. The 1,000-job stage sustained 8.22/s
with two Docker workers. Job completion percentiles include queue waiting; no
isolated queue-latency claim is made. Local 1,000 and 10,000 submission stages and
controlled nested/16-MiB/mixed-input measurements are separately recorded in
PERFORMANCE.md. A completed 100,000-submission warm-cache run sustained 119.45/s
with one unique artifact; all 100,000 results were cache hits. Repeated inputs
never count as unique recovered binaries.

Exact production verification throughput, multi-host utilization, million-input
capacity, isolated S3 throughput and complete stage telemetry are not measured.
No enterprise capacity tier is inferred from these workstation tests.

## Reliability evidence

Eight live HTTP/SDK smoke checks passed: reconstruction, namespace bundle, recorded
verification properties, source retrieval, API restart persistence, queued
cancellation, stopped-worker queue persistence and expired-lease reclamation.

Six deployed fault checks passed: actual worker SIGKILL during recovery, lease retry,
object outage readiness failure, object persistence after restart, database outage
reporting, and database persistence after restart. The test took 72.013 seconds and
was restricted to the owned local Compose project. Local tests additionally cover
atomic-write failure preserving previous output, process-death lock release,
concurrent duplicate computation, cancellation not cached, memory-limit
termination, malformed manifest continuation, transient storage failure,
idempotency conflicts, dead letters and stale lease-owner fencing.

Actual process termination during result persistence and native-scanner timeout
were not exercised. Persistence failure was injected at the atomic-write/storage
boundary; this is not equivalent to every possible crash ordering. Native timeout
is blocked by the disabled native path. Distributed network partition recovery,
long-duration chaos testing, backup restore drills and all aggregate-disk exhaustion
cases remain outstanding.

## Security controls and limitations

Uploads are bounded and authenticated. API ownership checks are tenant scoped;
request rates, pending jobs and ingested storage are quota controlled. The API
accepts neither arbitrary server paths nor remote URLs. Object keys are tenant
scoped; local stores use private directories, safe regular-file reads, hashes and
atomic replacement. Recovered content renders as text, not HTML. Logs do not
contain source or artifact bytes. No external model telemetry is present.

The executed Compose audit verified non-root API/recovery execution, read-only
root, dropped capabilities, no-new-privileges, active default seccomp, memory/CPU/
PID limits, no host/home/socket mounts, loopback API binding, and failed worker
external-egress connection. Recovery children have sanitized environments and
bounded CPU, wall time, output and memory. This is useful defense in depth, not a
native exploit containment certification. The coordinator still holds service
credentials and shares a container boundary with recovery subprocesses.

**Untrusted native verification is disabled.** Requests fail explicitly with
`ISOLATION_UNAVAILABLE` (API rejects exact mode). No host libyara fallback or
substitute runtime is used. A disposable stronger sandbox, its transport,
attestation, isolation audit and hostile-input tests remain required. QEMU is
installed on this Mac, but no isolated per-job Linux guest was provisioned or
audited; availability of an emulator alone does not satisfy this requirement.

Other open security gates include TLS/SSO, per-component storage permissions,
aggregate concurrent-upload admission, retention/deletion/orphan cleanup,
base-image and object-server vulnerability scanning, independent penetration
review and stronger tenant isolation. Do not expose this installation publicly.
The locked Python dependency scan reports no known vulnerabilities after upgrading
the web framework dependencies; that does not cover native images or prove absence
of vulnerabilities. Initial findings and the final scan are both retained.

## Verification and preservation

The final local CI run passed **119 tests**, Ruff and Mypy (**63 source files**),
built wheel/sdist and passed locked Python dependency scanning. One upstream
Starlette test-client deprecation warning remains. No tests were skipped in this
run. The original 79 tests passed after Docker became available. The pinned
upstream YARA 4.5.8 build passed **19/19** native upstream tests.

The new independently implemented scalar interpreter compared **106 rules over
seven samples (742 rule observations)** with exact native 4.5.8. It handles a
precisely bounded scalar/undefined subset and rejects string/global/unsupported
semantics. A further 100 shrinkable property-generated cases compare with the
separately identified trusted 4.5.4 host runtime. This is not a complete independent
proof; shared format/specification assumptions and unsupported constructs remain.

Production results record actual inspection/reconstruction checks. Historical
compile, structural, finite-runtime and restricted-proof mechanisms are preserved
for trusted research fixtures; none is automatically claimed for new submissions.
Finite runtime agreement is not universal equivalence.

All **2,099 frozen evidence files** remain unchanged and the pre-edit archive hash
matches. Pre-existing project metadata, README, ignore rules, package version and
additive CLI registration changed; no core algorithm module changed. Historical
reports support 1,244 rule-containing
source-derived development cases and Phase 9 972/974 first-pass, 974/974 adapted
recovery. The historical broad native corpus was not rerun in full; see
PHASE10_AUDIT.md for the distinction between preserved and newly executed evidence.

## Executed deployment and release preparation

The owned Compose project was built and started with:

```sh
docker compose --env-file build/phase10/deployment.env -f deploy/compose/compose.yaml up -d --build --scale worker=2
```

The running stack is a loopback API on port 8745, two recovery coordinators,
PostgreSQL and SeaweedFS S3 with persistent volumes. Database and objects have no
published ports. Initial unavailable MinIO pulls and incorrect upstream-test
working-directory invocation are retained in logs; final outcomes use successful
executions, not proposed configuration. The final image was rebuilt after source
changes, then live smoke and deployment-security checks passed again.

The release process builds a normalized source archive, builds wheels from two
clean source extractions, compares hashes, checks packaged assets and installs
without dependencies in a clean virtual environment. Release artifacts and their
executed manifest are under `build/phase10/release`. Python dependencies are pinned
and a CycloneDX SBOM is recorded. No remote CI, image publication or signed
supply-chain attestation was performed. There is no Git metadata; a reviewed local
initialization procedure is supplied in RELEASE_CHECKLIST.md and was not executed.

Kubernetes/Helm, autoscaling, stronger native workers and distributed failure
exercises are deferred behind incomplete prerequisite milestones. No unused
configuration is presented as deployed infrastructure. No paid cloud resources,
public endpoints, external organizations or remote repositories were used for
publication or outreach.

## Mandatory acceptance criteria

1. Standalone compiled binary ingestion: **pass for actual laboratory bytes**;
   independently acquired binary validation remains blocked.
2. Artifact identification: **pass within tested supported formats**; broad
   real-world accuracy is unestablished.
3. Ordinary non-YARA rejection: **pass**, zero supported false positives in 1,740 controls.
4. Bounded embedded extraction: **pass for controlled declared extents**; blinded
   independently prepared positives remain missing.
5. Deterministic reconstruction: **pass**, including preserved namespace bundles.
6. Independently recorded verification: **partial**, scalar/native laboratory
   evidence exists; untrusted production runtime verification is unavailable.
7. Historical regressions: **pass**, tests and frozen evidence preserved.
8. Multiprocess batch processing: **pass**, bounded process-per-job execution.
9. Durable persistence: **pass**, live PostgreSQL/S3 restart checks.
10. Interrupted-workload resume: **pass**, persisted cache and expired lease recovery.
11. API integration: **pass**, actual authenticated HTTP/SDK/browser checks.
12. Secure storage: **partial**, scoped/private/immutable controls tested; retention,
    deletion, stronger IAM and independent review remain open.
13. Worker resource enforcement: **pass within tested local limits**.
14. Native runtime isolation: **not met**, disabled pending stronger sandbox.
15. Single-server deployment test: **pass for local Compose**, not production approval.
16. Measured throughput/latency: **pass for recorded workloads**, measurement gaps explicit.
17. Failure recovery: **partial**, executed fault cases pass; full required fault matrix incomplete.
18. Reproducible packaging: **pass locally**, two normalized source builds and two
    clean-extraction wheel builds matched; this is not publication or signing.
19. Supported-format limitations: **pass**, documented and machine-readable.
20. No LLM dependency: **pass**.

## Remaining milestone dependencies

A–C have implemented, tested bounded functionality with the documented format and
streaming limits. D–E provide a working local service foundation; native isolation,
complete storage lifecycle and operational telemetry remain incomplete. F is blocked
on authorized independently acquired artifacts and an independent positive cohort.
G has not been executed; no cluster readiness is claimed. H has local packaging and
user documentation, but no reviewed version history, production security signoff
or private-beta readiness.

Operational work still required: native sandbox; retention/deletion; aggregate
upload admission; narrower credentials; richer metrics/alerts; backup restoration;
remaining crash points; actual multi-host stage pools and deployment tests.
Research limitations: unsupported binary families/architectures, reliable bounds
for overlays, externally obtained artifact distribution, complete scalar/string
semantics and proof coverage. These are separate from the operational blockers.

Use DEPLOYMENT.md for the quick start, API.md for integration, OPERATIONS.md for
lifecycle/troubleshooting and REAL_WORLD_EVALUATION.md for authorized collaborator
intake. The permitted readiness level is local static-analysis development only.
