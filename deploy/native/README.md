# Dedicated Linux native-verification host

This profile is a high-trust coordinator on a dedicated Linux host. It is not the
API or ordinary recovery-worker profile. The coordinator has private database and
object-store access plus Docker control; each scanner sandbox receives only one
immutable compiled artifact, recovered source and bounded verification samples.

Requirements: Linux 5.6 or newer, x86-64 or ARM64, cgroup v2 CPU/memory/PID
controllers, reviewed Docker Engine, at least 2 GiB available memory, a private
filesystem rooted at `/var/lib/yaradec-native`, and no untrusted users on the host.
The official gVisor installation documentation is at
https://gvisor.dev/docs/user_guide/install/ and Docker configuration at
https://gvisor.dev/docs/user_guide/quick_start/docker/. Guest `dmesg` output is not
accepted as runtime identity; the host inventory, runtime binary version, image ID,
policy digest and executed test record must agree.

1. Run `scripts/phase12_linux_preflight.py` and retain its JSON.
2. Review `install-runsc-ubuntu.sh`. Its default invocation is read-only preflight.
   For installation, set a reviewed exact `YARADEC_RUNSC_PACKAGE_VERSION`, run it
   as root with `--install`, and review `/etc/docker/daemon.json` before restart.
3. Build `yaradec-native-sandbox:4.5.8-phase12` from this Dockerfile. Record the
   immutable image ID; never configure a mutable tag alone.
4. Execute `scripts/phase12_sandbox_tests.py --runtime runsc`. All twelve tests
   must say `PASS`, `accepted_attestation` must be true, and no limitation may be
   present. A skipped, blocked, failed, `runc`, or `CONTROL_PASS` result is not
   acceptable.
5. Use `scripts/phase14_attest.py` to rerun the suite and issue a signed v2 record
   bound to the current machine, boot, daemon, runtime binary, image, policy, cgroups,
   restrictions and exact suite source. Do not reuse a historical v1 record as a
   production authorization token.
6. An operator independently verifies and pins the public-key digest, host identity,
   validity and reviewed suite digest in a root-owned trust file. Configure
   `YARADEC_SANDBOX_ATTESTATION`, `YARADEC_SANDBOX_SIGNATURE`,
   `YARADEC_SANDBOX_TRUST`, and the exact image ID in `native-verifier.env`.
7. Install the reviewed 0.5.0rc1 wheel and `native-verifier.service`. The worker now
   refuses to start the exact pool unless the live host/runtime/image/policy match
   a trusted, signed, complete, unexpired attestation. See
   `docs/PHASE14_ATTESTATION_TRUST.md` for rotation and revocation.
8. Only after the verifier is healthy may the separately reviewed API deployment
   set `YARADEC_NATIVE_VERIFICATION=runsc-attested`.

Rotate the attestation after a reboot, kernel, `runsc`, Docker, scanner-image,
policy, cgroup, restriction, trust or test-suite change, and at least every 30 days.
The provided procedure uses seven days. Disable exact admission before
maintenance. Retain reports without artifact contents. Never mount a home directory,
Docker socket, credential file, or shared tenant store into a scanner container.
