# Phase 13 private-beta readiness report

Date: 2026-11-26  
Candidate: 0.4.1  
Decision: **BLOCKED — two external-evidence gates remain**

## Decision

The Linux native-isolation blocker is closed for one specifically recorded local
Ubuntu ARM64 VM. The project now has genuine `runsc` execution, twelve passing
security probes, a detached Ed25519 signature over the accepted attestation and
successful exact YARA 4.5.8 runtime comparison inside that sandbox.

Private-beta readiness is still blocked. No externally supplied authorized Class
A/B artifact and no real external-user session exists. The project did not invent
either. The ordinary macOS-hosted service remains private on loopback and reports
`ISOLATION_UNAVAILABLE` for exact verification; the VM attestation must not be used
to enable a different host.

## Gate evidence

### PASS — supported Linux `runsc` deployment

- QEMU/HVF Ubuntu 24.04.5 LTS ARM64, kernel 6.8.0-147-generic.
- 8 virtual CPUs, 8,302,870,528 bytes RAM, ext4 root, cgroup v2 with CPU, memory
  and PID controllers.
- Docker Engine 29.1.3 with systemd cgroups.
- Signed gVisor apt package `runsc 20261123.1`; runtime output
  `release-20261123.1`, OCI spec 1.2.1.
- Canonical Ubuntu cloud image SHA-256 matched the published checksum.

Evidence: `build/phase13/linux-preflight.json`, `vm-host-inventory.txt`,
`vm-runsc-install.log` and `attestation-signature-verification.txt`. The deployment
follows the official gVisor installation and Docker runtime procedures:
https://gvisor.dev/docs/user_guide/install/ and
https://gvisor.dev/docs/user_guide/quick_start/docker/.

### PASS — twelve isolation probes

All Phase 13 revision tests passed using runtime `runsc`, image
`sha256:2ffecffefa39d5ab37dc2e51edd12c21cbc219503303c8010662a1dff7d7bc2e`
and policy digest
`0abbddb8c40e0ffb0719c287ad339165e9093855c2317c7c74288481fca79738`:
prohibited host path, credential/tenant separation, network denial, CPU, memory,
PID and wall limits, scanner crash, output cap, cleanup, no false verification and
concurrent-job isolation.

The first genuine run was retained and failed because a 16-PID harness setting
could not start gVisor. Resource bisection showed the production policy's 32-PID
limit starts normally. The next run exposed that mode-0400 inputs owned by the
coordinator were unreadable by scanner UID 10001 on Linux. Candidate 0.4.1 fixes
this by using mode 0444 files and mode 0755 job directories beneath a mode-0700
host staging root; the sandbox mount remains read-only. Failed evidence was not
relabelled. Evidence: `runsc-isolation-report.json`,
`runsc-isolation-report-revised.json`, and final
`runsc-isolation-report-accepted.json`.

### PASS — cryptographically verifiable attestation

The accepted JSON was installed mode 0444 on the VM and signed using a VM-local
Ed25519 private key retained under `/etc/yaradec` mode 0600. The detached signature
verifies both in the VM and on the development host. The private key was not copied.

- Attestation SHA-256: `91c128ee1d899de3479d0d65e4f25d10c8b298acda0c2ab8ce63ddcf544a5745`
- Public-key SHA-256: `cf668ece287239fc9126e88aa21fcf2d058cc9dda41a1d5354676ab1a740a5e9`
- Signature SHA-256: `9dc7682f140d6d18330c5b750798289b8a544bbf339d4661294d5ef0e7ec153f`

This protects integrity and ties the record to the retained VM key. It is not a
third-party certificate or a claim that sandbox escape is impossible.

### PASS — version-matched native verification

The signed attestation was validated against the live host/runtime/image/policy.
Inside that `runsc` sandbox, libyara reported version 4.5.8, commit
`84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`, arena version 21, two of two
controlled samples agreed and no scan errors occurred. Finite agreement is not a
formal equivalence proof. Evidence: `build/phase13/attested-protocol.json`.

### BLOCKED — independently sourced artifacts

Count: **0 Class A/B artifacts from 0 external producers**. No compatibility or
recovery rate is reported. The immediately usable local-only/private-service kit,
manifest template, retention choices and blinded first-attempt procedure are in
`docs/PHASE13_CONTRIBUTOR_PACKAGE.md`. It has not been sent.

Required human action: an authorized external producer must supply or locally run
at least one genuine Class A/B artifact with a completed authorization/provenance
manifest. The intended cohort remains 25–50 artifacts from multiple producers;
smaller initial contributions remain evidence but do not justify a broad rate.

### BLOCKED — actual external-user pilot

Count: **0 participants and 0 sessions**. The aggregator was executed against an
empty real-session directory and correctly kept `pilot_completed=false`. The
operator/participant workflow is ready in `docs/PHASE13_PILOT_PACKAGE.md` but was
not distributed.

Required organizational action: approve a private endpoint/certificate and
incident channel, provision distinct tenant credentials, and authorize three to
five outside researchers to perform all seven tasks with legitimate Class A/B
material.

### PASS — production security, correctness and reliability rerun

- 136 Python tests passed; Ruff and Mypy were clean.
- Independent checker: 1,250/1,250 artifacts accepted and all five mutations
  rejected; Phase 9 condition identity reproduced for 972 and 974 accepted pairs.
- Live SDK/API recovery, namespace export, verification evidence, cancellation,
  lease reclaim and persistence checks passed.
- Tenant-fenced retention deleted the expired control and retained the content-free
  audit event.
- Seven deployed SIGKILL/API/object/database fault checks passed in 72.74 seconds.
- The runsc probe suite separately covered native crash, timeout, output rejection,
  cleanup and false-verification behavior.
- The locked dependency audit found zero known vulnerabilities.
- All 749 frozen Phase 12 evidence files (60,914,301 bytes) remain unchanged.

## Remaining dependencies

1. **External artifact owner:** authorize and execute the Class A/B intake.
2. **Three to five external researchers:** perform the real pilot tasks.
3. **Institution/operator:** approve the private endpoint, production certificate,
   participant identities and incident channel before remote access.

No public deployment, paid resource, outside contact, proprietary scraping, model
invocation or synthetic participant record occurred. The release is prepared
locally and remains unpublished.
