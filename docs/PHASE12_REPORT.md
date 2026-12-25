# Phase 12 report: validation, attestation and private-beta gates

Date: 2026-11-26  
Candidate: 0.4.0  
Readiness: **local/private deployment candidate; independently validated private
beta is not ready**

## Outcome

Phase 12 converted the remaining adoption claims into executable gates. The
service now has a dedicated-Linux deployment procedure, a canonical native
sandbox policy, structured attestation validation, 12 benign isolation probes,
provenance-enforced blinded intake, automatic retention, an external-pilot record
format, and a reproducible 0.4.0 candidate workflow. The enabled local/private
path passed its security and operational review.

The milestone is not complete as an independently validated private beta. This
machine is macOS arm64 with Docker Desktop. Its Linux VM has cgroup v2 and `runc`
but no `runsc`; consequently all 12 requested gVisor cases are `BLOCKED`, the
attestation is not accepted, and exact verification remains fail-closed. No
authorized Class A/B artifacts and no actual external pilot participants were
available. Controlled Class C evidence was kept separate and never relabeled.

## Preserved baseline

Before Phase 12 changes, the complete Phase 11 evidence directory and both 0.3.0
packages were frozen. The final preservation pass rehashed 65,051 files totaling
276,360,609 bytes and found zero mismatches. The immutable baseline records that
Phase 11 did not attest native isolation and was not published. Evidence:
`build/phase12/phase11-release-baseline.json` and
`build/phase12/phase11-preservation-check.json`.

## Native isolation and attestation

The exact-verification worker remains a separate pool. An exact worker now refuses
startup unless its current Linux host, live `runsc` version, immutable scanner
image, exact YARA 4.5.8 build, policy digest, cgroup v2 state and complete current
test suite match an accepted `yaradec.sandbox-attestation/v1` record. The record
must contain all 12 PASS results, no environmental limitations and a success time
no more than 30 days old. Accepted results carry the actual attestation. There is
no fallback to `runc`, `yara-python`, a historical research oracle or in-process
native loading.

The scanner image is `yaradec-native-sandbox:4.5.8-phase12`, image ID
`sha256:2ffecffefa39d5ab37dc2e51edd12c21cbc219503303c8010662a1dff7d7bc2e`.
Its policy uses one container per job, non-root UID/GID 10001, no network, a
read-only root, no capabilities, no-new-privileges, a single read-only job input,
40 MiB `noexec` temporary storage, 1 CPU, 1 GiB memory/swap, 32 PIDs, a 60-second
wall limit, 32 MiB output cap and forced cleanup.

The 12-test harness exercised prohibited paths, credentials/tenant separation,
network denial, CPU/memory/PID limits, timeout, crash containment, output limit,
cleanup, false-verification prevention and concurrent-job separation. Every case
was observed as `CONTROL_PASS` under `runc`. The same suite requested with `runsc`
recorded 12 `BLOCKED` outcomes because that runtime is absent. These control
observations demonstrate test mechanics and Docker policy behavior only; they are
not gVisor evidence. The exact 4.5.8 scanner also passed the frozen controlled
protocol under `runc`, again with no security claim.

Reproducible preflight, installation and execution material is in
`deploy/native/`, `scripts/phase12_linux_preflight.py`,
`scripts/phase12_sandbox_tests.py`, and `schemas/sandbox-attestation-v1.json`.

## Independent-artifact workflow

Intake schema v2 requires a provenance class (A independent production, B
independently compiled research, or C controlled), producer identifier,
authorization basis, processing mode and result-retention decision. Stage A is
write-once and preserves the first recovery before an evaluator can reveal source
or observations. Stage B validates the commitment and first-attempt digest, then
records compilation, structural and runtime outcomes separately; compilation is
never described as semantic equivalence.

One controlled Class C artifact exercised the workflow in 0.133 seconds. It was
recognized and reconstructed, and its reveal commitments matched. Compilation,
structural validation and runtime verification remained `NOT_RUN`; independent
accepted count remained zero. No fixed real-world denominator or recovery rate is
reported because no authorized Class A/B cohort existed. The reusable, unsent
participant material is in `docs/PHASE12_EXTERNAL_INTAKE_KIT.md`.

## External pilot

The invite-only guide defines seven tasks: submit an artifact, retrieve recovered
source, inspect verification evidence, export a bundle, understand an unsupported
case, submit a batch and delete data. The aggregator rejects simulated/internal
sessions. Its executed report contains zero participants, zero sessions and a
blocked readiness effect. No organization was contacted and no public or paid
service was created. Evidence: `docs/PHASE12_PILOT_GUIDE.md` and
`build/phase12/external-pilot-report.json`.

## Security, privacy and operations

The private TLS profile passed upload, queue, reconstruction, deletion and
fail-closed exact-verification checks through loopback-only HTTPS, with HSTS and no
direct API port. Containers use read-only roots, dropped capabilities,
no-new-privileges and finite resources. Tenant authentication, cross-tenant 404s,
same-content namespace separation, traversal/malformed input defenses, body and
rate limits, log redaction, cancellation and retry fencing remain covered by the
test suite.

Schema 3 makes retention deadlines mandatory. Healthy ordinary workers perform a
bounded sweep at least once per minute using the same tenant/reference fencing as
explicit deletion. The live smoke removed an expired controlled artifact in 1.10
seconds and retained a content-free audit event. Orphan-object garbage collection
is still not implemented.

The backup drill restored the database, migrations 1–3 and objects into disposable
resources in 1.67 seconds. Seven deployed fault checks passed in 75.26 seconds;
native isolation faults remain `NOT_RUN` without accepted `runsc`. Incident and
retention procedures are in `docs/INCIDENT_RESPONSE.md` and
`docs/DATA_RETENTION.md`.

## Performance and quality evidence

The direct cold controlled matrix measured 100 supported artifacts at 1,372.79/s,
100 unsupported versions at 95,838.96/s, 100 non-YARA inputs at 142,323.43/s,
100 embedded controls at 1,434.37/s, and a 400-input mixed workload at 3,330.84/s.
The mixed result was exactly 200 supported, 100 unsupported and 100 absent. All
were Class C or negatives; independent-artifact performance, external concurrency
and native `runsc` throughput are `NOT_RUN`.

The final Python suite passed 136 tests. Ruff and Mypy were clean. The locked
production dependency audit reported no known vulnerabilities and a CycloneDX
SBOM was generated. The private-beta security review found no enabled high-severity
issue, but retains the three milestone blockers below.

## Open blockers and next actions

1. Provision a dedicated supported Linux host, install the reviewed pinned `runsc`
   package, pass all 12 tests, issue an accepted attestation, then repeat native
   fault, cleanup and throughput measurements.
2. Obtain authorization for a fixed 25–50 item Class A/B cohort from more than one
   independent producer; execute blinded first attempts and evaluator reveals with
   every submission retained in the denominator.
3. Run the seven tasks with three to five actual outside researchers behind
   production PKI/private identity, an exercised support path and the incident
   channel; record usability, correctness and deletion evidence.

Additional known limitations are self-signed local PKI, no SSO, shared trusted
service storage credentials rather than per-component IAM/RLS, no orphan-object
collector, and no multi-host saturation or rollback exercise. No package, image,
artifact or service was published, no third party was contacted, and no model was
invoked.
