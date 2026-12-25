# External compiled-artifact research intake kit

This kit is prepared for later, separately authorized outreach to university
cybersecurity researchers, security operations and forensics teams, open-source
YARA maintainers, and security engineering partners. It has not been sent by the
project. Participation is voluntary and must be approved before any transfer.

## Purpose and eligible evidence

YaraDec statically identifies and reconstructs supported classic compiled YARA
arenas. The study needs nonconfidential compiled artifacts created independently
of YaraDec. Class A means a genuinely used or distributed authorized production
artifact. Class B means an external collaborator independently compiled a research
rule collection. Class C means a YaraDec/project fixture; it is accepted only as a
control and never counted toward independent validation.

Eligible inputs include standalone compiled rules, nonstandard extensions, and
artifacts inside authorized packages. The contributor must have authority to
provide or locally process them. Do not submit proprietary, export-controlled,
regulated, incident-sensitive, or third-party content without the appropriate
approval. Source is optional. YaraDec does not require disclosure of answer keys.

## Processing choices

- `local-only`: the contributor runs the reviewed wheel and intake command in an
  environment they control. Raw artifacts do not leave that environment.
- `private-service`: an approved participant uses a restricted, authenticated
  deployment. This option remains unavailable until the private-beta gates pass.
- Raw retention may be forbidden. Recovered results may be retained privately for
  blinded evaluation or reduced to aggregate-only evidence. Redistribution is a
  separate explicit choice: prohibited, results-only, or permitted.

Every submission uses `schemas/independent-intake-v2.json` and records SHA-256,
producer, organization, authorization basis and status, acquisition date, claimed
YARA release, compilation environment, provenance class, processing mode, source
availability, redistribution, raw retention and result retention. Rejected and
unsupported attempts remain in the denominator without retaining prohibited bytes.

## Blinded evaluation

Stage A receives only the compiled artifact and permitted non-answer metadata. It
preserves the first attempt, recovery timing, unsupported features and a digest of
the private recovered result. Source-known contributors provide only a commitment
to the source bundle at this stage.

Stage B is performed by an independently designated evaluator. The evaluator
reveals the source bundle locally, checks its commitment and the immutable first-
attempt digest, then records compilation, structural and runtime checks that were
actually executed. Compilation alone is never labeled semantic equivalence. If an
attested native sandbox is unavailable, those checks remain `NOT_RUN`.

## Contributor agreement template for legal review

The contributor represents that they are authorized to provide or locally process
the listed artifacts for security research. Ownership does not transfer. YaraDec
will follow the manifest's processing, retention and redistribution selections;
will not publish the artifact, original source or recovered rules without separate
written permission; and will report aggregate outcomes without identifying content.
The contributor may request deletion at any time using the documented authenticated
deletion procedure. Normal backups follow the disclosed lifecycle and are not an
independent publication channel. Security issues should be reported privately using
the mutually agreed channel established before participation. This template requires
legal and institutional review before use and is not legal advice.

## What a contributor receives

Where permitted, the contributor receives the identification report, reconstructed
namespace-aware source bundle, exact limitations, unsupported diagnostics, checks
actually performed, verification disagreements and deletion confirmation. They are
asked to report incorrect output, misleading status, missing format support,
unexpected disclosure, performance problems and workflow/documentation failures.

No public upload endpoint exists. No organization should be contacted and no file
should be transferred merely because this kit exists.
