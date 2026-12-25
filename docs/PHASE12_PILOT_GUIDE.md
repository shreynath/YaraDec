# Invite-only external pilot guide

Status: prepared, not launched. Actual outside participation is currently zero.
Internal developer simulations do not qualify.

Before inviting anyone, require an accepted Linux `runsc` attestation, approved
private endpoint/identity controls, reviewed intake agreement and incident channel.
Use three to five authorized researchers or security engineers with legitimate
Class A or B artifacts. Give each participant a distinct tenant and token; never
share credentials, object namespaces, result links or artifacts between tenants.

Provide the installation/private-access instructions, five-minute quick start,
supported-format matrix, verification-level explanations, privacy/retention policy,
error-reporting process and deletion procedure. Participants perform and time:

1. Submit one compiled artifact.
2. Retrieve reconstructed source when complete.
3. Inspect verification properties and limitations.
4. Export a namespace-aware source bundle.
5. Identify an unsupported or partial construct.
6. Submit a batch.
7. Delete all submitted data and confirm 404 afterward.

Record one pseudonymous JSON document per session using
`schemas/pilot-session-v1.json`. Record failures, incorrect results, documentation
issues, incidents and support interventions even if a task is later retried. Do not
place artifact contents, source, tokens, filenames, rule names or personal data in
the session record. `scripts/phase12_pilot.py` rejects internal simulations and
Class C evidence, aggregates only actual sessions and never treats an empty record
directory as a completed pilot.

Pause the pilot immediately for suspected cross-tenant access, incorrect deletion,
credential exposure, native isolation failure, silent corruption or misleading
verified status. Follow INCIDENT_RESPONSE.md, preserve content-free identifiers and
timestamps, disable exact admission, and do not erase evidence to conceal failure.
