# Phase 14 independent-validation readiness

Date: 2026-11-27  
Candidate: 0.5.0rc1, unpublished  
Decision: **EXTERNAL-VALIDATION READY — PRIVATE BETA BLOCKED**

## Decision and actual external evidence

All internally executable preparation is complete. An independent researcher can
install the wheel, run one supported command against an authorized artifact, preserve
the first attempt, inspect private results, export only consented metadata, validate
bundle integrity, and perform an optional blinded reveal without repository scripts.

Private-beta readiness is not claimed. The actual counts are: Class A artifacts **0**;
Class B artifacts **0**; independent producers **0**; completed external participants
**0**; completed blinded external evaluations **0**; accepted external recoveries **0**;
verification disagreements **0**; pilot support/security incidents **0**. The one
executed intake is the explicitly labelled benign Class C control and is excluded from
every external denominator. No organization was contacted and no service was exposed.

Machine decision: `build/phase14/readiness.json`. Seven gates are blocked by external
or organizational dependencies; no internally tested gate failed.

## Engineering implementation

- `yaradec pilot doctor|evaluate|export|validate|reveal|sessions|cohort` provides the
  installed local workflow, schemas, privacy controls, cohort denominators, and pilot
  aggregation. Exclusive reservation occurs before recovery. Failed and interrupted
  first attempts cannot be overwritten; adaptations use a separate linked record.
- Versioned evidence bundles export only a contributor-approved field allowlist. The
  validator rejects unknown schema versions, missing/extra fields, inconsistent
  provenance, modified payloads, and disclosure without permission. Hashes establish
  integrity only; documentation states the scientific trust limits.
- The external provenance model records authorization, acquisition/build context,
  four separate permissions, confidentiality, ground-truth commitment, evidence type,
  fixture reuse, and overlap review. Unknown remains `UNKNOWN`. Cohort reports retain
  submitted, rejected, duplicate, incomplete, unsupported, partial, disagreement, and
  inconclusive denominators per producer.
- The console now requires upload authorization confirmation and offers source export
  and artifact deletion. The SDK accepts a trusted CA file and exposes deletion.
- Attestation v2 requires an explicitly trusted Ed25519 key and fails closed for
  revoked/expired/untrusted keys, altered signatures, stale evidence, suite-digest
  changes, remote Docker contexts, or live host mismatches. It binds the current
  machine/boot, daemon, runtime binary, kernel, image, YARA build, policy, cgroups,
  restrictions, suite source, timestamps, and expiry. Production executes the immutable
  image digest. Private keys are absent from release artifacts.
- The previous intake writer now uses exclusive records. Historical Phase 13 evidence
  and the frozen academic evaluation remain unchanged.

## Executed evidence

- **166 Python tests passed** with the owned PostgreSQL integration database and pinned
  exact YARA 4.5.8 image; Ruff and Mypy are clean. Thirty focused privacy, ledger,
  schema, signature, revocation, expiry, tampering, host-binding, and fail-closed tests
  passed. One Starlette/httpx deprecation warning remains non-blocking.
- The independent checker again accepted 1,250/1,250 historical compatible artifacts
  and rejected all five mutations. Phase 9 independent condition identity and mutation
  reports were reproduced separately.
- Fresh live loopback checks passed SDK recovery, namespace/source export, verification
  retrieval, restart persistence, cancellation, queue recovery, lease reclaim, tenant-
  fenced retention, and seven deployed API/database/object/worker fault scenarios.
- The snapshot-backed Ubuntu 24.04 ARM64 VM reran all twelve genuine `runsc` probes.
  It issued a signed host-bound v2 attestation; the validator accepted its explicitly
  scoped validation trust and rejected a changed payload. A Class C first attempt then
  passed independent structure, exact compilation, and 40/40 finite runtime samples in
  that sandbox. The ordinary macOS service still reports `ISOLATION_UNAVAILABLE`.
- Locked production dependencies have zero known vulnerabilities. A CycloneDX SBOM is
  retained. The source archive and wheel reproduced twice, the wheel passed a clean
  install and full contributor workflow, and deterministic contributor/pilot kits were
  built. Nothing was published.
- All Phase 13 readiness reference hashes still match. The workspace has no `.git`
  metadata, so no commit identity is claimed; file manifests and package hashes are used.

The v2 VM evidence is local validation trust, not institutional operator approval or a
third-party security certification. gVisor reduces host-kernel exposure but cannot prove
that sandbox escape is impossible. Finite runtime agreement is not formal equivalence.
Real-world performance remains unmeasured because no Class A/B cohort exists; the Phase
11 controlled cold-cache baseline is preserved and was not replaced with warm-cache data.

## Pilot, outreach, and operator materials

`PHASE14_CONTRIBUTOR_PACKAGE.md` is the five-minute self-service guide.
`PHASE14_PILOT_PROTOCOL.md` defines ten standardized tasks and distinguishes independent,
assisted, blocked, and internal-simulation sessions. `PHASE14_OUTREACH_DRAFTS.md` contains
email and short-message drafts for six recipient types; none were sent.
`PHASE14_OPERATOR_APPROVAL.md` is the unsigned go/no-go checklist.
`PHASE14_ATTESTATION_TRUST.md` defines trust onboarding, rotation, revocation, and material
change revalidation. Schema and participant templates are supplied alongside them.

## Exact next actions

1. **Project owner:** review the 0.5.0rc1 contributor/pilot archives and select an
   approved private incident contact; do not publish or send until organizational review.
2. **Research supervisor/PI:** approve the provenance/blinding protocol, participant
   population, retention language, and reporting plan; designate an evaluator who cannot
   reveal ground truth before witnessing the first-attempt seal.
3. **External artifact owners:** complete provenance and authorization locally, run the
   kit on genuine Class A/B material, review the evidence file, and share only expressly
   permitted fields. Record overlap/fixture review; difficult and unsupported results stay.
4. **Three to five external researchers:** execute all ten pilot tasks, label assistance,
   confirm deletion, and return content-free session records and concerns.
5. **Deployment operator/institution:** complete and sign the approval checklist, name
   owners and incident contacts, provision private TLS/identities/tenant credentials,
   onboard and exercise the intended host's public-key trust, rerun the exact/fault/
   retention checks there, then authorize private network exposure. Until then, keep the
   service on `127.0.0.1` and exact admission disabled.

