# Phase 15 independent adoption and private-beta qualification

Date: 2026-11-28  
Candidate: 0.5.0rc1, unchanged and unpublished  
Decision: **INDEPENDENT-ADOPTION READY — PRIVATE BETA BLOCKED**

## Engineering

Phase 15 did not add or duplicate product features. The Phase 14 release was frozen at
63 evidence files, and every source archive, wheel, contributor kit, pilot kit, and
operator kit still matches its recorded SHA-256. Product version `0.5.0rc1`, recovery
code, schemas, API, SDK, sandbox trust code, benchmarks, and research paper are
unchanged. New work is limited to adoption documentation, clean-distribution testing,
baseline/intake audit automation, evidence-only security reruns, collaboration packaging,
and the Phase 15 readiness decision.

The independently exercised contributor ZIP passed its internal `SHA256SUMS`, installed
in a new virtual environment without repository scripts, reported the expected version
and lower native-verification level, sealed a Class C first attempt, exported an
explicitly consented metadata bundle, validated its integrity, excluded artifact bytes,
recovered source, plaintext fixture strings, and local paths, and deleted the isolated
temporary data. This Class C run is installation evidence only.

Regression results: 166 Python tests passed with the owned PostgreSQL integration
database and pinned exact YARA image; Ruff lint and Mypy are clean; the locked dependency
audit found no known vulnerabilities. The optional Ruff formatter check reported that
28 pre-existing source/test files would be reformatted; no files were reformatted, to
avoid an unrelated baseline-wide change. This is not a lint, correctness, or security
failure.

Fresh deployed checks passed SDK/API recovery, namespace and verification retrieval,
restart/cancellation/lease behavior, tenant-fenced retention/deletion, and all seven
worker/API/database/object fault scenarios. The independent structural checker again
accepted 1,250/1,250 historical compatible artifacts and rejected five mutations;
Phase 9 frozen first-pass and post-adaptation results remain separate.

## External adoption package

`PHASE15_RESEARCH_COLLABORATION.md` is the concise non-paper overview of the problem,
supported formats, architecture, evidence, guarantees, limits, installation,
confidentiality, provenance, responsibilities, contributor results, and publication/
attribution terms. `PHASE15_ONBOARDING_CHECKLIST.md` is the single local-only path.
`PHASE15_COHORT_PROTOCOL.md` fixes the blinded configuration, target cohort, required
fields, duplicate/overlap review, denominators, source reveal, and post-adaptation
separation. `PHASE15_RECRUITMENT_DRAFTS.md` contains five concrete requests and a short
initial message. No draft was sent.

The deterministic review package is
`build/phase15/yaradec-0.5.0rc1-research-collaboration.zip`, SHA-256
`2fce6cc187237635cdf1490d5113c6b24021a36d27e26e11edb0865731059666` at the
time of this report. It contains the collaboration documents and unchanged contributor,
pilot, and operator kits. It contains no external artifact, participant record, private
key, or approval and remains undistributed.

## Artifact evaluation

The approved locations checked were Phase 14 external bundles, Phase 15 authorized
intake bundles/artifacts, Phase 14 external pilot sessions, and Phase 15 participant
sessions. They contain zero external evidence bundles, zero raw intake artifacts, and
zero participant sessions. Therefore actual results remain:

- Class A artifacts: 0.
- Class B artifacts: 0.
- Independent producers: 0.
- Blinded external first passes: 0.
- Accepted external recoveries: 0.
- External verification disagreements: 0.

Status is `BLOCKED_EXTERNAL_ARTIFACTS`. No public-corpus benchmark, Class C control,
distinct hash, or internally compiled artifact was relabelled. The 25–50 artifact and
two-producer cohort is a recruitment target and is `NOT_RUN`, not a failed artificial
quota.

## External-user pilot

Actual participants: 0; sessions: 0; tasks attempted/completed: 0; errors: 0; support
interventions: 0; documentation issues: 0; verification confusion: 0; recovery failures:
0; privacy concerns: 0. Status is `BLOCKED_EXTERNAL_PARTICIPANTS`. Automated clean-
install work is explicitly excluded from the pilot. No feedback record was fabricated.

## Security and hosted scope

Phase 14's signed Ed25519 trust enforcement and twelve-probe gVisor evidence remain
intact and scoped to the recorded snapshot VM/boot. They do not authorize a future
hosted environment. The ordinary service remains on `127.0.0.1`; native verification
is not enabled there. Any hosted pilot must provision its own host, trust anchors,
current attestation, exact-runtime checks, identities, TLS/PKI, tenant mapping, data
policy, monitoring, retention/backup/deletion, incident contact, shutdown, update, and
rollback evidence. No signed operator approval exists and no P0 security issue was found.

## Readiness gates

Passed: Phase 14 freeze, release integrity, collaboration package, clean local-only
onboarding, regression/security tests, no unresolved P0 blocker, and preservation of
the scoped sandbox evidence.

Blocked: actual hosted sandbox approval, external artifacts, blinded first pass,
external pilot, minimum participant count, signed operator approval, and approved
TLS/identities/incident contact.

Not run: external cohort evaluation and hosted pilot. Failed gates: none. The complete
machine record is `build/phase15/readiness.json`.

## Exact next actions

1. **Project owner:** review the collaboration ZIP and recruitment language, select an
   approved incident contact and intake channel, and request faculty approval before
   sending anything. Keep the release unpublished until that decision.
2. **Faculty supervisor/research lead:** approve the participant population, consent/
   attribution and retention language, fixed cohort protocol, and blinded evaluator;
   decide whether institutional or ethics review is required before recruitment.
3. **External contributors:** after approval, verify the package hash, run the local-only
   checklist against genuinely authorized Class A/B material, inspect the export, and
   share only consented evidence. Source disclosure remains optional.
4. **Pilot coordinator and three to five outside researchers:** execute the ten real
   tasks, label assistance, preserve negative results, confirm deletion, and submit
   content-free feedback records.
5. **Deployment operator:** complete all operator signoffs, approve private TLS/PKI,
   identities, tenants, network, data lifecycle, monitoring, incident response and
   rollback; then provision the intended sandbox host and rerun its own attestation,
   exact-runtime, fault, retention, and shutdown tests before any hosted access.

These are human and organizational dependencies, not unresolved decompiler defects.

