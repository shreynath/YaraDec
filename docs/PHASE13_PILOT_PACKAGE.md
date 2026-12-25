# Phase 13 external pilot package

Status: operationally prepared, not launched. Zero external sessions exist.
Do not create a session record until a real authorized participant begins.

## Operator prerequisites

- Three to five outside researchers or security engineers, each with legitimate
  Class A/B material and documented authorization.
- An organization-approved private endpoint, production certificate/private DNS,
  distinct tenant credentials, retention decision and private incident channel.
- The reviewed 0.4.1 wheel, supported-formats documentation and contributor kit.
- One observer/timekeeper who does not operate the interface for the participant.

The accepted Phase 13 `runsc` attestation is tied only to its recorded Ubuntu VM.
It does not authorize enabling exact verification on any other host. Keep exact
verification disabled unless the participant's job is routed to that matching
attested configuration.

## Participant workflow

The participant chooses the console, CLI/SDK or local-only installation, then
performs all seven tasks without sharing credentials or artifacts:

1. Submit one authorized compiled artifact.
2. Retrieve the recovery output.
3. Inspect the performed verification checks and limitations.
4. Export the namespace-aware result bundle.
5. Interpret one genuine unsupported/partial outcome when available; otherwise
   record the task as not applicable rather than fabricating an error.
6. Submit a small authorized batch.
7. Delete every submitted artifact and confirm subsequent 404 responses.

The observer records start/end timestamps, task status and elapsed seconds,
unexpected failures, incorrect results, documentation issues, incidents and the
number of support interventions. Do not record filenames, rule names, content,
tokens, personal details or organization names. Use a random pseudonymous ID.

Validate each real session against `schemas/pilot-session-v1.json`, store it in a
restricted directory, and aggregate only after the session ends:

```sh
python scripts/phase12_pilot.py restricted-real-sessions \
  --output build/phase13/external-pilot-report.json
```

The aggregator requires Class A/B provenance and rejects internal simulations.
`pilot_completed` requires at least three distinct real participant IDs; presence
of records alone is not a readiness pass.

## Pause conditions

Immediately pause admission for cross-tenant access, failed deletion, credential
exposure, incorrect or silently corrupted output, sandbox/attestation mismatch,
or misleading verification status. Follow `docs/INCIDENT_RESPONSE.md`, preserve
content-free identifiers and timestamps, and keep the service private.
