# Production threat model — Phase 12

Scope: authorized, potentially adversarial files submitted to a loopback-only service.
Submitted executables and archive entries are never executed. Detection and recovery
are static Python operations. No production path invokes models or a host libyara.

Phase 14 strengthens the optional exact-verification pool. A signed record is accepted
only through an operator-pinned Ed25519 public key and trust file; signature validity
alone does not establish trust. The record is tied to the current machine and boot,
local Docker daemon, runtime binary, immutable image, YARA build, policy, cgroups,
tested restrictions, exact suite digest, validity period, and revocation state. Remote
Docker contexts and historical v1 records fail closed. Ordinary Compose and local CLI
execution continue to report `ISOLATION_UNAVAILABLE`.

Trust boundaries:

- The authenticated API streams bounded uploads into temporary storage. It never
  imports the parser, loads a compiled ruleset, or accepts server paths/remote URLs.
- PostgreSQL contains tenant ownership, jobs, leases, quotas and audit metadata.
  Content is stored in a private filesystem or S3 bucket using tenant-scoped keys.
- Queue workers hold metadata/object credentials. Disposable recovery subprocesses
  inherit an allowlist of environment variables, not service credentials. They
  receive only the submitted file, isolated work directory, and fixed policy.
- The Compose recovery worker runs non-root, with a read-only root, dropped
  capabilities, no-new-privileges, Docker's default seccomp, capped memory/CPU/PIDs
  and tmpfs. The internal network provides storage/queue connectivity. No Docker
  socket, home directory or repository mount enters the service containers.
- Native verification for third-party compiled artifacts is **disabled by default**.
  Phase 12 adds a Linux-only gVisor coordinator, one-shot exact scanner protocol
  and strict `SandboxAttestation` loader, but the development host has no `runsc`
  runtime. The historical research oracle mounts research inputs and is for trusted
  fixtures. A standard container alone is not an adequate trust boundary for
  malicious compiled rules. The 12 benign probes passed only as `runc` control
  observations; the `runsc` attempt was blocked. Accepted host-owned attestation
  on a dedicated Linux host remains a release blocker before enabling this property.

The local CLI's disposable Python process is resource isolation, not a native-code
security sandbox. On macOS RSS is monitored by the parent; Linux adds RLIMIT_AS.
File/archive byte limits are fixed before core parsing. Deadlines contain graph
and inverse-search work, whose historical internal limits remain authoritative.

API controls: bearer tokens are configured as SHA-256 hashes, tenant-scoped access,
PostgreSQL-backed request rates, input/storage/pending-job quotas, bounded JSON
bodies, UUID identifiers, opaque upload IDs, no cross-tenant result reuse.
Tokens remain in memory in the dashboard; recovered text uses textContent.
No telemetry uploads, analytics SDKs or content-bearing log labels.

Known gaps: no production PKI or SSO, independently audited sandbox, malware-grade
native verification, per-tenant IAM/RLS, hard object-store retention/garbage
collection, globally bounded aggregate upload temp-space admission, or separate
extraction/recovery pools. The API is not approved for public exposure. Storage
credentials are shared by trusted service components. Deploy only on an owned
machine with untrusted tenants disabled until security review closes these gaps.
A loopback self-signed TLS profile has been exercised; it is deployment evidence,
not approval for external exposure.
Do not expose the loopback port or publish an image as part of these instructions.

Upstream warning: https://yara.readthedocs.io/en/stable/commandline.html — loading
untrusted compiled rules may execute malicious code. Static validation does not
prove native loading safe. Finite runtime agreement is not universal equivalence.
