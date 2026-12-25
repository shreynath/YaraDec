# Release preparation and rollback checklist

Release candidate: 0.5.0rc1, external-validation-ready local/private deployment
candidate. It remains unpublished and private-beta blocked. The Phase 12/13 executed
checks below are historical evidence; current Phase 14 commands and results are in
`PHASE14_READINESS.md` and `build/phase14/readiness.json`.
Do not advertise private-beta, public production or distributed readiness.
Phase 20 does not clear those gates. The Mailstrix candidate is still not
byte-identical, five pattern discrepancies remain unresolved, and the recovered
rules stay unpublished.

## Executed checks

- Phase 11 was frozen before changes and all 65,051 files (276,360,609 bytes)
  plus both 0.3.0 packages were rehashed without a mismatch.
- The Python suite passed 136 tests. Ruff and Mypy completed cleanly.
- Locked production dependencies reported no known vulnerabilities; a CycloneDX
  SBOM is retained with the release evidence.
- Private TLS ingress, same-tenant deletion, automatic retention, backup/restore
  and seven deployed fault checks passed on the owned Compose deployment.
- The 0.4.0 source and wheel were built reproducibly twice and installed in a
  clean environment. SQL migrations 1–3 and dashboard assets are packaged.
- Twelve isolation probes passed as `runc` controls. The requested `runsc` suite
  was blocked because that runtime is absent; no control result is an accepted
  strong-isolation attestation.
- The exact 4.5.8 scanner processed the controlled frozen protocol under `runc`.
  This is runtime compatibility evidence, not a security boundary claim.
- Class C blinded intake, first-attempt preservation and reveal commitments were
  exercised. No Class A or B artifact was obtained.
- The external-pilot aggregator was run with an empty authorized-session set and
  correctly reported zero participants and a blocked milestone.

## Open release gates

Before an independently validated private beta:

1. Execute and pass the 12-test suite under `runsc` on a dedicated supported Linux
   host, issue an accepted current attestation, and repeat native faults/performance.
2. Evaluate a fixed authorized Class A/B cohort from more than one independent
   producer through the blinded intake and independent reveal workflow.
3. Complete the seven pilot tasks with three to five actual authorized outside
   participants, production PKI/private identity and an exercised incident channel.

Orphan-object garbage collection, per-component IAM/RLS, SSO, multi-host rollback
and saturation testing remain limitations. They are not implicitly satisfied by
local unit tests. No remote CI ran because this workspace has no Git repository or
remote. The candidate is unpublished and unsigned.

## Release archive controls

- Build with a fixed `SOURCE_DATE_EPOCH`; compare two normalized sdists and two
  wheels, record SHA-256, dependency lock, image identities and SBOM.
- Install the wheel without repository imports and exercise the included benign
  compiled fixture.
- Keep secrets, build evidence, partner inputs, private results, volumes, models,
  downloaded sources and research corpora out of both archives.
- Do not publish packages/images, expose a port, create a remote or contact a
  contributor as part of release assembly.

## Rollback

Stop claiming work, let active children drain or leases expire, and back up the
database plus object storage as one unit. Preserve the immutable previous image
ID. Schema versions 1–3 initialize additively and idempotently. Repoint the API and
all workers together to a schema-3-compatible image, or restore the matching
pre-migration database and objects. Run readiness, retention and a controlled
submission after rollback. Preserve failed jobs and audit records for diagnosis;
do not erase volumes to conceal errors.
