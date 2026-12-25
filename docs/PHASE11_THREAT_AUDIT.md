# Phase 11 threat-boundary audit and blocker matrix

Audit date: 2026-11-24. Baseline: Phase 10 release 0.2.0, immutable archive hash
`3a1af436b0d768e0af351535f1e19dc7b4f6694431aa05c80de763d1effadcda`.
All 2,099 earlier frozen evidence files remain a separate protected set.

## Untrusted-data execution map

The API streams artifact bytes through Starlette into a bounded temporary file,
hashes them with Python's OpenSSL-backed `hashlib`, and sends them to S3 through
the SDK/TLS stack. It performs no format parsing, subprocess launch, compilation,
or libyara load. Pydantic's native core sees bounded control-plane JSON, not binary
artifact contents.

The recovery coordinator retrieves one tenant-owned object, verifies its SHA-256,
and writes one private job file. It starts a fresh Python subprocess with a sanitized
environment. That child parses PE/ELF/Mach-O in Python and uses standard-library
ZIP/TAR/GZIP support. ZIP deflate and GZIP reach CPython's native zlib bindings;
hashing and some interpreter primitives are native code. These are therefore part
of the hostile-input surface even though submitted executables are never executed.
The child has CPU, address-space (Linux), file-descriptor, recursion, output and
wall limits. It has no service credentials. On local Compose it still shares the
worker container's kernel and filesystem namespace, so this boundary contains
resource faults but is not a native exploit sandbox.

Static recovery itself does not import yara-python, call libyara, execute submitted
programs, or start user-selected commands. The macOS supervisor invokes `ps` to
measure child RSS; no artifact bytes enter that command. Shells and filenames are
not constructed from submitted metadata.

Historical `verification/exact_runtime.py`, `verification/compare.py`, build scripts,
and the exact C scanner reach native libyara. They are trusted-research interfaces
and must never be substituted for the production verifier. The Phase 11 scanner
payload reaches `yarac`, `yr_rules_load`, and `yr_rules_scan_mem` only after a
trusted coordinator materializes fixed files into a per-job read-only mount.

The proposed Linux native coordinator has database/object credentials and Docker
control, making it high-trust. It is intentionally separate from the API host. The
scanner container receives only the original arena, recovered source bundle and
bounded samples. It receives no credentials, arbitrary object keys, host home,
repository, Docker socket, or network. Output is size bounded and schema/build/hash
attested before any verification property is accepted.

## gVisor and Firecracker decision

gVisor `runsc` is the first candidate because it is available for Linux ARM64 and
x86-64, replaces the workload's direct host syscall surface with the Sentry, and
fits the one-container-per-job protocol. It still relies on host cgroups for resource
controls and is not unconditional protection. A dedicated, patched Linux host,
runtime attestation, disabled networking and minimal read-only mounts remain required.
See the official [installation requirements](https://gvisor.dev/docs/user_guide/install/),
[architecture introduction](https://gvisor.dev/docs/architecture_guide/intro/) and
[security model](https://gvisor.dev/docs/architecture_guide/security/).

Firecracker remains the escalation candidate for higher-risk tenants or a failed
gVisor audit. It requires Linux KVM, a maintained guest image, jailer policy, block
device lifecycle, measured boot/attestation and a narrow guest transport. Docker
Desktop on this Mac exposes neither KVM nor Firecracker. Creating an unreviewed guest
image here would add claims without evidence, so no Firecracker backend is enabled.

## Prioritized blocker matrix

| Priority | Gate | Current evidence | Required closure |
| --- | --- | --- | --- |
| P0 | Untrusted native isolation | Scanner protocol passes trusted `runc`; host has no `runsc` | Dedicated Linux `runsc` host, runtime/image attestation, hostile-input and escape-oriented audit |
| P0 | Independent artifacts | Zero authorized external artifacts | 25–50 target from authorized multiple environments; all attempts recorded |
| P0 | Private-beta users | No external user exercise | Approved collaborators complete end-to-end intake and deletion exercise |
| P1 | Complete verification performance | Exact compile/runtime blocked by P0 | Cold unique measurements on enabled verifier pool |
| P1 | Native failure recovery | Protocol/unit faults only | Kill scanner during compile/scan/persist on runsc host; prove lease recovery |
| P1 | Deployment security | Local TLS profile, no production PKI/SSO | Private DNS/certificates, host hardening review, secrets integration |
| P1 | Storage lifecycle | Tenant-scoped deletion added | Retention sweep, backup restore and deletion audit on beta infrastructure |
| P2 | Observability | Bounded status metrics and structured logs | Stage histograms, alerts, verifier health, backup/retention metrics |
| P2 | Distributed capacity | PostgreSQL lease queue, local replicas | Multi-host pool tests and measured backpressure/fairness |

Native verification remains disabled by default. Setting an API feature flag is
not an isolation demonstration; the native worker independently refuses execution
unless Linux, `runsc`, and the exact configured image ID are all present.
