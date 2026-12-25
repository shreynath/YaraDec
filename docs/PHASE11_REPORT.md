# Phase 11 execution report

Date: 2026-11-24. Release candidate: 0.3.0. Evidence-supported readiness:
**local/private deployment candidate only; not private-beta ready**.

The implementation advances isolation, authorized intake, lifecycle, performance
evidence and operations without weakening Phase 10's fail-closed behavior. It does
not satisfy the two P0 gates: this macOS host cannot demonstrate Linux gVisor
`runsc`, and no authorized independent artifact supplier or external user was
available. Native verification remains disabled. No public service, paid
infrastructure, customer data, proprietary input, or language model was used.

## Baseline and code changes

The Phase 10 source/release baseline is stored read-only as
`build/phase11/phase10-release-baseline.{json,tar.gz}`. Its archive SHA-256 is
`3a1af436b0d768e0af351535f1e19dc7b4f6694431aa05c80de763d1effadcda`.
The preservation check rehashed all 2,099 Phase 9 frozen evidence files with no
missing file or mismatch and verified the Phase 10 release hashes recorded by the
baseline.

Principal implementation changes:

- Linux-only gVisor verification coordinator with exact image-ID gating, per-job
  private staging, a narrow immutable protocol, bounded deterministic samples,
  output schema/build/hash attestation, time/output/cancellation limits and cleanup.
- Pinned scanner image for YARA 4.5.8 commit
  `84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`; ordinary and exact jobs use separate
  pools, and exact API admission is an administrative attestation flag.
- Strict artifact manifest authorization/hash validation, nonretention mode,
  blinded source commitment and separate reveal verification.
- Tenant-scoped artifact/result deletion with active-job fencing, quota decrement,
  reference checks and content-free audit; schema migration 2 adds retention data.
- Loopback HTTPS profile, hardened gateway, dedicated-verifier systemd template,
  backup/restore and rollback procedures.
- Cold unique, HTTPS API, fault, sandbox, preservation and reproducible-release
  tooling. Version is 0.3.0.

## Sandbox capabilities and exact scope

The implementation supplies no service credentials to the scanner; disables
networking; runs UID 10001 with all capabilities dropped and no-new-privileges;
uses a read-only root and read-only per-job input; provides bounded temporary
storage; caps CPU, memory, processes, output and wall time; and removes every job
container. It validates scanner schema, arena version 21, YARA version/commit,
original SHA-256, sample count, scan errors and agreement. Externals fail closed
because trusted values are not available through this protocol.

Actual host evidence is narrower:

- Docker offers only `runc` and `io.containerd.runc.v2`; `runsc` is absent and the
  host is not Linux. Firecracker/KVM is also unavailable.
- A benign `runc` control demonstrated no network egress, read-only root, absent
  host home, non-root execution and no-new-privileges. It makes no sandbox claim.
- The exact protocol compiled and compared one controlled artifact on two finite
  samples with two agreements and no scan errors, attesting exact YARA 4.5.8,
  commit and arena. Finite agreement is not formal equivalence.
- Unit tests cover default-deny construction, bounded samples, wrong-build
  rejection, caps and closed-host behavior. Ordinary workers cannot claim exact
  jobs, which report `ISOLATION_UNAVAILABLE` without `runsc`.
- Network/filesystem denial, exhaustion, cancellation cleanup and escape-oriented
  review inside gVisor were **not demonstrated**. Live native failure injection and
  complete verification throughput were consequently not run.

gVisor is not treated as unconditional protection; host cgroups and dedicated-host
hardening remain required. Firecracker remains an escalation option if review calls
for a KVM-backed boundary rather than a syscall-kernel sandbox.

## Independent artifact intake

Independently acquired authorized cohort: **0 artifacts**. Independent external
users: **0**. There is no real-cohort recognition, recovery, structural,
exact-compilation or runtime rate, and no accuracy denominator is fabricated.

One project-authored YARA 4.5.8 namespace fixture exercised the workflow as a
controlled laboratory case only. It passed authorization/hash validation, used
nonretention mode, kept source hidden during recovery, reconstructed, and matched
the evaluator's later source-bundle commitment. It is excluded from the target
cohort. The schema, partner guide and legal-review agreement template are ready.

## Cold unique-artifact performance

The cold corpus contains 10,000 distinct SHA-256 controlled YARA 4.5.4 outputs;
9,900 were newly compiled after a 100-file smoke run. They are not real-world or
independently distributed artifacts.

- Direct stages: 10,000/10,000, zero failures, 1,527.90 inputs/s, peak RSS 88.2 MB.
- Full two-worker run: 10,000/10,000 in 552.72 s, 18.09/s, zero failures/cache
  hits, worker-duration p50/p95/p99 120.23/124.40/127.09 ms.
- Cold 250-item scaling: one 9.91/s; two 21.19/s; four 37.97/s; eight 65.42/s.
  Sixteen was not run on the 14-logical-CPU host because the safety cap is eight.
- Trusted exact compile: 100/100 in 0.543 s under `runc`; no runtime or isolation
  claim.
- HTTPS deployed run: 1,000 uploads at 157.19/s; two-worker completion 8.66/s;
  zero failures; 10 sampled results reconstructed; all 1,000 artifacts deleted.

Fresh process startup/supervision at roughly 0.12 s, not the roughly 0.00015 s
median decompilation, is the limiting stage for these simple artifacts. Complete
native verification performance is explicitly unmeasured.

## Reliability, access control and operations

Live fault injection passed seven checks in 72.51 s: a recovery-worker SIGKILL was
reclaimed after lease expiry, retried and reconstructed; API restart preserved the
result; object-store outage forced not-ready and recovered; and database outage was
explicit with the completed job preserved. Atomic/fenced tests additionally cover
stale commits, duplicate idempotency, cancellation, retry exhaustion/dead letter,
storage retry and content-lock release. The result-persistence kill window was not
live-killed.

Authentication, cross-tenant 404 behavior, tenant namespaces, quotas, active-job
deletion fencing and exact/ordinary separation are regression tested. The TLS
profile passed authenticated upload, durable processing, reconstruction and deletion
with a local seven-day certificate and no public exposure. A gateway PID-ceiling
health defect was corrected from 64 to bounded 128, then reported healthy. Database
and object restore into disposable resources passed all checks in 2.28 s with schema
versions 1 and 2. Base local Compose remains operational on loopback port 8745.

## Quality and release evidence

- Pytest: **128 passed**, one third-party deprecation warning, 4.48 s.
- Ruff: all checks passed.
- Mypy: no issues in 65 source files.
- Locked dependency audit: no known vulnerabilities in the scanned environment.
- CycloneDX SBOM generated. Reproducible source/wheel and clean-install checks are
  recorded by `build/phase11/release/manifest.json`; images remain local and the
  candidate is not published.

## Unresolved release blockers

P0: demonstrate every required denial/limit/cleanup property on a dedicated Linux
`runsc` host; and process an authorized, multi-environment independent cohort with
approved external collaborators completing intake, analysis, verification and
deletion. Until then, exact verification stays off and the service must not accept
untrusted external submissions.

P1/P2: live native failure recovery and capacity on that host; production PKI,
private DNS/SSO and secrets integration; automatic retention and orphan cleanup;
base-image/object-server scanning; richer verifier/backup metrics; and multi-host
backpressure, fairness and rollback exercises. Current evidence supports a tested
local/private deployment candidate, not private-beta or production readiness.
