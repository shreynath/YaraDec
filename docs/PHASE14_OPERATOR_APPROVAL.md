# Private-beta operator approval package

Remote access stays disabled until every mandatory field is completed and signed by
the responsible organization. This file is a checklist, not an approval.
After approval, create `build/phase14/operator-approval.json` from
`PHASE14_OPERATOR_APPROVAL_TEMPLATE.json`; the readiness gate requires all four named
signoffs and every ownership/policy field. Do not set its booleans before signatures.

## Deployment decision record

- Deployment owner and on-call backup: ______________________________
- Approved host, private network, DNS, and exposure boundary: __________________
- TLS issuer, certificate renewal owner, and trust-distribution method: __________
- Participant identity source, credential delivery, revocation, and tenant mapping: _
- Artifact authorization reviewer and intake contact: ___________________________
- Data classification, retention period, backup lifecycle, and deletion SLA: ______
- Incident-response contact, hours, escalation, and participant notification path: _
- Dedicated sandbox execution host and revalidation owner: ______________________
- Logging/monitoring owner and content-redaction review: _________________________
- Database/object backup, restore evidence, and rollback owner: __________________
- Accepted residual risks and prohibited uses: __________________________________
- Approved participant IDs and enrollment window: _______________________________

## Mandatory technical evidence

- [ ] Organization-managed TLS was tested from a participant trust store.
- [ ] API has no bypass port; exposure is limited to the approved private boundary.
- [ ] Every credential maps to one tenant and has an expiry/revocation procedure.
- [ ] Upload, result, source, verification, batch, cancel, and deletion paths are
      tenant-fenced; cross-tenant requests return 404 without confirming existence.
- [ ] Request, storage, pending-job, input, decompression, time, memory, process, and
      output limits match the reviewed configuration.
- [ ] Retention, backup expiry, deletion confirmation, and content-free audit events
      match the disclosed policy.
- [ ] The exact-verification worker uses an operator-pinned public key and trust file;
      the attestation signature, unique host/boot binding, runtime binary, immutable
      image, scanner build, policy, cgroups, restrictions, suite digest, timestamps,
      expiry, revocation, and live host all match.
- [ ] Private signing keys are absent from release and deployment bundles.
- [ ] Restore, rollback, scanner crash/timeout/output cleanup, service faults, and an
      incident-channel exercise passed on the intended environment.
- [ ] External artifact and pilot evidence gates passed without simulations.

## Go/no-go and signatures

Any failed mandatory check, expired/revoked attestation, unresolved security/privacy
incident, absent Class A/B evidence, fewer than three completed external participants,
or missing approval is NO-GO. Disable new admission and exact verification before
maintenance. Revalidate after a host boot, kernel, Docker, gVisor, scanner image, YARA
build, policy, cgroup, restriction, test-suite, signing-key, or trust-policy change.

Deployment owner — name/signature/date: _________________________________________

Security reviewer — name/signature/date: ________________________________________

Data owner/privacy reviewer — name/signature/date: ______________________________

Research supervisor or PI — name/signature/date: ________________________________

