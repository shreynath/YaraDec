# Private research-partner artifact intake

This workflow is for organizations and researchers authorized to supply compiled
YARA artifacts. It is not a public upload program. Do not submit confidential or
proprietary detection content unless your organization has approved the transfer.

Before transfer, agree on who may inspect the artifact, whether it may be retained,
whether recovered source or aggregate results may be shared, and a deletion date.
Transfer through an approved private channel outside YaraDec. The operator records
the received file's SHA-256 before analysis and creates an
`independent-intake-v1.json` manifest conforming to the checked-in schema.

For a blinded source-known evaluation, the submitter gives the evaluator the
original source separately. The intake manifest contains only a SHA-256 commitment
over the canonical JSON source bundle. The recovery operator runs:

```sh
.venv/bin/python scripts/phase11_intake.py evaluate private/manifest.json \
  --output private/evaluation
```

The report contains no original source and marks ground truth unrevealed. Only
after recovery is sealed does the independent evaluator run the `reveal` command
with a separate hash-to-source-bundle JSON document. A matching commitment proves
the bundle was fixed before reveal; it does not itself prove semantic equivalence.

Every attempted submission, including rejected authorization, hash, format and
recovery cases, remains in the private evaluation report. Source-unavailable cases
are reported separately. `retention_allowed: false` uses an ephemeral analysis
store and does not persist the raw file in YaraDec's store. The operator must also
remove the separately transferred input according to the agreed process.

## Submission agreement template for legal review

This template is operational scaffolding and requires counsel review before use.

- Submitter identifies the organization and confirms authority to provide the file.
- Submitter states whether it owns the artifact or has permission from its owner.
- Submitter classifies redistribution as prohibited, results-only, or permitted.
- Submitter states whether YaraDec may retain the file and for how long.
- Submitter states whether original source exists and whether blinded comparison is allowed.
- Operator agrees to private handling, access logging, bounded analysis, and deletion on request.
- Neither party treats finite runtime agreement as a universal correctness guarantee.
- Security incidents, verification disagreements, or accidental sensitive-content
  disclosure are reported through the parties' agreed private contact channel.
- No artifact, recovered source, organization name, or result is published without
  separate written authorization.
