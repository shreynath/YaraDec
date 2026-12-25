# Independent artifact cohort protocol

The recruitment target is approximately 25–50 distinct authorized artifacts from at
least two independent producers, if available. This is a target, not permission to add
controls, relabel fixtures, drop failures, or invent a denominator.

## Fixed evaluation configuration

Before the first external artifact, record the candidate version and wheel hash,
backend declaration, recovery policy hash, evidence-bundle schema, independent checker
revision, exact compiler/runtime identity, sandbox attestation reference when available,
and cohort inclusion rules. Freeze that configuration separately from participant
material. A material change creates a post-adaptation configuration; it never replaces
the original first pass.

For every submission, validate authorization and the provenance record before analysis.
Investigate identical hashes, known project fixtures, near duplicates, common source
lineage, and reused compiled outputs. Class A/B requires a separate `independent-confirmed`
overlap review. Keep rejected, duplicate, unsupported, incompatible, partial, failed,
inconclusive, and source-unavailable records in their applicable denominators.

## Blinded first pass

1. Reserve the artifact hash before reconstruction and witness the reservation/seal.
2. Provide reconstruction only the compiled bytes and permitted non-answer provenance.
3. Detect the container/format and statically establish candidate boundaries.
4. Recover deterministically with the frozen policy.
5. Run the independent structural checker.
6. Run exact compilation/runtime validation only in the recorded eligible environment.
7. Seal the attempt before developer inspection or ground-truth access.
8. Reveal committed source only to the authorized evaluator, if that track was approved.
9. Record fixes as linked post-adaptation runs.

## Required artifact-level record

The evidence bundle and provenance record jointly retain producer, input SHA-256,
compiler/build environment, claimed YARA release, permissions, artifact byte size,
container/format detection, recovery status, rule count, exact compilation, independent
structure, runtime status/sample count, verification limitations, elapsed time, peak RSS,
and typed errors. Do not infer an original compiler version from arena version 21.

For cohort reporting, classify extraction as not applicable for a standalone arena,
successful when a supported embedded candidate was established and recovered, failed
when a supported container yielded no accepted candidate, or inconclusive when boundary
evidence was ambiguous. Keep this evaluator classification beside the sealed bundle; do
not alter the bundle. Report compatible target separately from the contributor's claimed
compiler version.

## Reports and denominators

Run `yaradec pilot cohort APPROVED_BUNDLE_DIRECTORY --output external-cohort.json`.
Report overall and per producer: submitted, authorization/provenance accepted, unique,
compatible, structurally valid, complete, partial, unsupported/failed, exact-compiled,
runtime-verified, disagreements, and inconclusive. Report Class A and B separately.
Rates must name their denominator; do not calculate a recovery percentage when the
cohort is too small to support the intended claim.

Post-adaptation results may describe engineering improvement but never become blinded
first-pass evidence. Source text, binaries, confidential strings, participant identity,
and organization identity remain outside aggregate reports unless separately authorized.

