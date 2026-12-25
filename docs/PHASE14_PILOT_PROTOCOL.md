# Phase 14 external researcher pilot protocol

Target: three to five genuine outside cybersecurity researchers. Internal dry runs
may test this protocol but never count as participants or external evidence.

Before a session, the operator assigns a random participant identifier, confirms
artifact authorization and Class A/B provenance, identifies local or approved hosted
mode, and supplies the kit without answer keys. The observer may time tasks and
clarify safety rules, but does not operate the interface. Record assistance honestly.

Each participant attempts, in order: install or access YaraDec; run readiness checks;
analyze one authorized compiled artifact; retrieve and inspect recovered source;
interpret verification and limitations; export an allowed evidence or source bundle;
submit a small authorized batch when appropriate; identify a genuine unsupported or
limited result; delete evaluation data; and submit privacy-safe feedback. Batch may be
not applicable only with a reason. Do not fabricate an error for the limitation task.

Copy `pilot-session.template.json` when the session begins. Record timestamps, task
status and duration, error categories, unexpected behavior, documentation confusion,
support interventions, recovery outcomes, privacy or security concerns, and suggested
improvements. Use `independent`, `assisted`, `blocked`, or `internal-simulation` as the
session kind. Do not record personal names, employer, filenames, rule identifiers,
source, strings, credentials, or confidential diagnostics.

Validate and aggregate completed records with:

```sh
yaradec pilot sessions restricted-session-directory --output pilot-report.json
```

The gate requires at least three distinct authorized external participants who
complete the workflow, permits separately labelled assisted completions, rejects
internal simulations, and remains blocked for unresolved security/privacy concerns
or invalid records. Store raw feedback in a restricted location; publish aggregate
counts only. Pause admission for cross-tenant access, failed deletion, credential
exposure, incorrect or silently corrupted output, sandbox mismatch, or misleading
verification. Follow `INCIDENT_RESPONSE.md` through the pre-approved private contact.

