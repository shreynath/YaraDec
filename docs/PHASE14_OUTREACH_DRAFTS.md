# External research outreach drafts

These drafts are ready for review and personalization. No recipient, address, or
institution is implied, and no message has been sent.

## Shared factual description

YaraDec is a deterministic static-analysis tool that reconstructs source-equivalent
rules from the supported classic YARA 4.5.8 serialized arena format (version 21,
twelve sections, 64-bit little-endian). It also inspects a bounded set of ZIP, TAR,
GZIP, PE, ELF, and thin Mach-O containers. It does not support every YARA version,
YARA-X, encrypted archives, or all compiled pattern graphs. Compilation and finite
runtime agreement are evidence, not universal correctness or formal equivalence.

The project has internal controlled and frozen public-corpus evidence, exact 4.5.8
compiler/runtime checks, independent structural checks, authenticated tenant-aware
service tests, and a tested gVisor host. It has zero independently acquired Class A/B
artifacts and zero external pilot participants as of 2026-11-27. It is external-
validation ready, not security-certified or private-beta approved.

Participation asks a researcher to use a local-only package or an operator-approved
private service, analyze material they are authorized to possess, inspect the result,
export only consented metadata, delete it, and provide content-free feedback. Source
disclosure is optional. The participant controls artifact retention and result
disclosure. No artifact, source, or recovered rule is published or redistributed
without separate permission. Effort depends on installation policy and artifact
complexity; the coordinator should agree on a session window rather than promise a
fixed duration. Participants receive reconstruction results, explicit limitations,
and a portable integrity-checked evidence bundle useful for their own evaluation.

## Email variants

### Research supervisor or principal investigator

Subject: Review and oversight request for YaraDec external validation

I am preparing an independent validation study for YaraDec, described below. I am
seeking research oversight for provenance, blinding, participant protocol, and claims
before recruiting contributors. Would you be willing to review the protocol and advise
whether local-only evaluation with authorized compiled YARA material is appropriate?
No artifact or source need leave the contributor's environment, and source disclosure
is optional. Results will report all denominators, failures, assistance, and limits.

[Insert shared factual description and intended retention/deletion policy.]

### University cybersecurity laboratory

Subject: Invitation to independently evaluate a compiled-YARA recovery tool

We invite authorized lab researchers to independently evaluate YaraDec using compiled
YARA artifacts produced through the lab's own workflow. The local-only path exports
only fields the contributor selects; raw rules and recovered source remain local. We
ask participants to run a standardized workflow and return a privacy-safe evidence
bundle plus usability feedback. Participation may reveal unsupported compiler or
pattern representations that improve the scientific boundary of the study.

[Insert shared factual description and approved study contact.]

### University SOC or security operations group

Subject: Local-only evaluation request for authorized compiled YARA artifacts

We are seeking operational feedback on YaraDec from a university security team. The
evaluation can run entirely inside your environment, with no binary, source, strings,
filenames, or proprietary metadata exported by default. We ask the team to confirm
authorization, exercise recovery and deletion, and share only an approved metadata
bundle. This is a research evaluation, not a production incident-response service.

[Insert shared factual description and incident contact.]

### Independent YARA researcher

Subject: Independent YaraDec reconstruction and evidence-bundle evaluation

Would you consider testing YaraDec with a compiled rule artifact you independently
created or are authorized to analyze? We are especially interested in compiler setup,
unsupported representations, verification interpretation, and whether the local-only
workflow can be completed without developer help. You choose what metadata, if any,
leaves your system; source disclosure is optional.

[Insert shared factual description.]

### Open-source YARA tooling maintainer

Subject: Compatibility review request for bounded compiled-YARA reconstruction

We are seeking a maintainer's independent review of YaraDec's narrow format claims,
failure labels, and portable evidence format. A contribution may be a locally compiled
research artifact or protocol review; no proprietary material is expected. We will
report incompatible and inconclusive cases and will not infer broad compatibility from
the existing 4.5.8 benchmark.

[Insert shared factual description.]

### Authorized industry security collaborator

Subject: Confidential local-only pilot for compiled YARA recovery research

We invite an authorized security collaborator to evaluate YaraDec under an agreed data
handling plan. The preferred path runs locally under your control and exports only
explicitly consented metadata. A private hosted path is possible only after operator,
identity, TLS, network, incident-response, and sandbox approvals. Ownership does not
transfer, and deletion/retention terms are captured per artifact.

[Insert shared factual description, legal review status, and approved contacts.]

## Short-message variants

- Supervisor/PI: I have an external-validation-ready compiled-YARA reconstruction
  study and would value review of its blinding, provenance, and participant protocol.
- Cybersecurity lab: Would your lab consider a local-only evaluation of YaraDec using
  an authorized independently compiled artifact? Raw rules need not leave your system.
- University SOC: We are seeking privacy-safe operational feedback on a local-only
  compiled-YARA recovery workflow; no content is exported by default.
- Independent researcher: Interested in independently testing a bounded YARA 4.5.8
  decompiler and its verification labels with your own authorized compiled artifact?
- Tool maintainer: Would you review YaraDec's narrow format claims, failure taxonomy,
  and integrity-checked evidence schema using nonconfidential research material?
- Industry collaborator: We have a confidential local-only evaluation path with
  per-artifact consent, retention, and disclosure controls; may I send the reviewed kit?

