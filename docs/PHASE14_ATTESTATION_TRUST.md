# Sandbox attestation trust and lifecycle

YaraDec accepts native verification only when `YARADEC_SANDBOX_ATTESTATION`,
`YARADEC_SANDBOX_SIGNATURE`, and `YARADEC_SANDBOX_TRUST` point to operator-controlled
files. A mathematically valid signature does not create trust. The operator obtains an
Ed25519 public key through an authenticated channel, verifies its SHA-256 out of band,
and adds it to a root-owned `yaradec.attestation-trust/v1` file with an explicit host
identity, validity interval, revocation state, and approved isolation-suite SHA-256.

The v2 signed record binds a machine/boot identity digest, Docker daemon ID/version,
kernel and architecture, gVisor runtime binary digest/version, immutable scanner image,
exact YARA build, policy digest, cgroup driver/controllers, tested filesystem/network
restrictions, suite revision and source digest, evidence digest, timestamps, expiry,
and signing-key digest. The verifier compares the signed binding to the live local
Docker host and executes the immutable image digest. Remote Docker contexts are denied.

Private keys remain mode 0600 on the dedicated validation host and are excluded from
packages. Rotate by creating a new key, validating its fingerprint through the same
authenticated process, adding an overlapping trust entry, issuing a fresh attestation,
then revoking the old entry. Distribute the trust update before deleting the old public
key. To revoke immediately, set `revoked: true`, distribute the trust file, stop exact
workers, and investigate results produced during the affected interval.

Reissue after any bound component changes and after every reboot because the boot ID is
part of the binding. Records may be valid for at most 30 days; the supplied operational
procedure uses seven days. A host compromise, signing-key compromise, cloned identifiers,
or untrusted root operator remains outside the cryptographic guarantee. Signatures and
hashes establish integrity and provenance under the configured trust relationship; they
do not establish sandbox perfection or semantic correctness.
