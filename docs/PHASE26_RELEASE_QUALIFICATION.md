# Phase 26 release qualification

This is the working release qualification record for Core 0.5.0rc3 and optional
Crypto 0.1.2. The final source-tree record and `build/phase26/final/release-check.json`
are authoritative for executed results. The copy packaged before execution is a
qualification protocol, not a self-issued release approval.

## Product and platform scope

The candidate contains Core/SDK and optional Crypto wheels, hash-pinned dependency
and build wheels, source, tests, benign examples, documentation, license inventory
and CycloneDX SBOM. It requires an existing CPython 3.13/macOS ARM64 interpreter.
It contains no Python venv, model weights, signing keys, Linux VM, app bundle or
installer package. Historical research archives remain preserved separately rather
than duplicating caches, machine-specific scripts and dependencies inside this release.

The builder uses two source copies and two fresh build venvs with networking denied.
The install uses a third fresh venv, an empty HOME, disabled user-site and pip cache,
no inherited YARADEC/PYTHONPATH settings, and OS network denial. This is a same-host
clean installation, not a separate VM or external participant. Native-library loading,
SDK compatibility, recovery, export, verification-unavailable handling, supplied-key
decryption, tamper rejection, uninstall and cleanup must pass before release-check
is written. Exact commands and exit codes are recorded in commands.json and first-user.json.

## Native verification

Saved Phase26 evidence records full 12-control isolation passes for 4.5.8, 4.5.2 and
4.2.0, three uncached production 4.5.8 runs with cleanup, and rejection controls for
wrong boot/runtime/image and expiry. The module-probe image failed crash containment
twice and was not signed. Those records expire on 2026-12-12 and are historical only.
The VM overlay referenced by the saved launch command is now missing. No expired
record authorizes current analysis. Native verification is blocked on the current
macOS host; no trust expiry or security policy is weakened.

## Crypto and SDK boundaries

Only existing supplied-key operations and maintained-library interoperability are
qualified. RSA-OAEP hash/MGF/label parameters remain explicit. AES-GCM and ChaCha20-
Poly1305 authenticate before plaintext publication; hybrid envelopes also require
payload authentication after key unwrapping. Raw RSA and legacy CBC are explicitly
unauthenticated. No sender authentication, keyless RSA recovery or secure Python
memory erasure is claimed. Private-key passphrases require a terminal; keys are
file inputs, not argument values. Atomic no-overwrite hardlink publication retains
private staging and rejects disk/permission failures and interruption without output.

Existing YaraDecClient, Job and Result imports retain authentication, upload, analysis,
status, result/source and deletion contracts. Local identify/analyze/compare/capabilities
helpers remain model-optional. Crypto remains a separate optional wheel.

## Distribution and supply chain

See MACOS_DISTRIBUTION.md for the channel distinctions and gated signing procedure.
Production Developer ID, notarization, release-signature trust and Gatekeeper acceptance
are not established. No upload, publication, participant contact or public service
is authorized by a successful local test. Pinned build-tool updates address the
previous recorded vulnerability findings; fresh database results are recorded separately
and do not prove absence of vulnerabilities. Native/Rust dependency SBOMs and notices
inside upstream wheels remain authoritative nested inventories.

## Research and readiness gates

Historical Phase25 evidence, model identities and research claims remain unchanged:
Mailstrix 16,093-rule reconstruction, exact compilation, structural classifications,
restricted proofs and finite differential observations are separate from unresolved
whole-artifact equivalence. PackGenome remains post-adaptation and legacy support
experimental. Neither specialized 1.5B nor 7B experiments established incremental
complete-rule recovery over deterministic methods. No model is trained or required.

Internal local use and authorized local research handoff require passing final
package checks. Public macOS distribution remains blocked on signing/channel and
redistribution review. Current-host native verification remains blocked. Hosted beta
remains gated on operator/participant/TLS/incident/tenant/retention evidence. External
replication has a prepared package but no unaffiliated execution. Academic submission
requires review, permissions and explicit submission approval. PHASE26_PILOT.md adds
the local handoff to the existing pilot kit without inventing participants.

## Executed qualification and evidence

The resumed qualification is recorded on 24 December 2026 (client local date).
Machine timestamps in evidence use UTC. All files below are under
`build/phase26/final/`; earlier Phase26 attempts and all Phase25 evidence remain
preserved. The baseline check rehashed all 99 Phase25 files enumerated in the
Phase26 baseline inventory without a mismatch. The original freeze also records
304 Phase25 manifest entries and ten claim bindings; those are historical counts,
not newly executed tests.

- Core/service: **348 passed, zero skipped**, including PostgreSQL integration,
  in `regression-final/full-pytest.log`. The nine service integration cases also
  ran separately in `regression-final/nine-integration.log`. Do not add nine to
  348. The existing Starlette/httpx deprecation warning remains.
- Crypto: **115 passed** in `crypto-tests.log`; separately replayed against the
  installed wheel in `installed-crypto-tests.log`. No combined Core+Crypto run
  is claimed. Controls cover wrong keys, tags, ciphertext, malformed envelopes,
  limits, private paths, existing outputs, flush failures, interrupted publication
  and permission/disk errors.
- Release/SDK: **18 passed** in `release-negative-tests.log`, and an independent
  installed-wheel replay in `installed-sdk-tests.log`. Covered archive traversal,
  case collisions, symlinks, duplicate JSON keys, corruption, expansion budgets,
  no-overwrite extraction and signature/extraction snapshot consistency, plus
  the existing HTTP SDK request/return contract and local optional helpers.
- Ruff: `ruff.log`; mypy: `mypy.log` (94 source files). Exact check scope is
  Core, tests, optional Crypto, new Phase26 scripts and the release verifier;
  historical experiment scripts are not newly declared lint-clean.
- Upstream: 4.5.2 **17/17**, 4.5.8 **19/19**, 4.2.0 **15/15** in
  `upstream-retry/`. Pinned commits are checked before execution. The first attempt
  failed because Docker was stopped; those logs remain in `upstream/`. The first
  Core run similarly had three skips; `regression-final/` supersedes that run.
- Interoperability: six supplied-key RSA OpenSSL cases and both directions of
  AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, including tamper/no-output
  controls, in `interop/`. These are library/CLI interoperability checks, not
  cryptanalytic research or proofs of primitive security.
- Offline installation: `commands.json`, `first-user.json`, `installed-files.json`
  and `release-check.json` record commands, exits, created files, modes and hashes,
  native import/loading through actual decryption, no-model Core installation,
  complete recovery/export and supplied-key demo, rejection controls and uninstall.
  Network access is denied by macOS sandbox policy for builds, install and workflow;
  the qualification does not claim a separate packet-capture or independent host.
- Reproducibility: two separate source copies and build venvs produce identical
  wheel hashes; two serializations produce identical source and offline ZIP hashes.
  `release-check.json` contains the exact hashes. Dependencies are identical pinned
  upstream wheel bytes, not independently rebuilt native libraries. Both builds
  share the same machine, OS, Python and compiler prerequisites.

## Package, licensing and vulnerability findings

The Phase25 ZIP was 13,640,273 bytes and included historical nested research archives
with machine-specific paths and a nested Ruff cache. Its manifest passed; integrity
did not establish universal runtime compatibility. Those archives remain unchanged
locally. The Phase26 product ZIP excludes them and is approximately 10 MB; exact
size and full recursive inventory are recorded in `release-check.json` and
`package-files.json`. Only two native extensions are shipped, CFFI and cryptography,
both ARM64; `native-binaries.json` records file, linked-library and signature checks.
Dynamic references are system libraries or the extension's rpath identity, not a
required development venv. Native debug/build strings and historical source scripts
still contain absolute paths; these are catalogued in `package-audit.json` and are
not installation configuration. Installed CLI shebangs and venv interpreter links
necessarily reference the new installation and prerequisite interpreter.

Each wheel's declared license and bundled notices are in `license-inventory.json`;
all shipped wheels have notices. Declarations include MIT/MIT-0, BSD variants and
Apache-2.0 alternatives. cryptography's embedded Rust SBOM and vendored notices,
and pip/setuptools vendored notices, remain in their wheels. The top-level SBOM
lists wheel components; it is not a flattened inventory of every transitive native
source component. Compiler/SDK/system libraries are host prerequisites, not shipped
executables. No third-party rule corpus or model checkpoint is included. Existing
model/license/evaluation records are preserved locally; model redistribution is
outside this package's approval scope. Full legal redistribution review remains
an operator gate, not a claim made by this inventory.

`vulnerability-check.json` records an OSV query for exact shipped PyPI dependencies
and build tools with **no reported findings**. It excludes first-party unpublished
packages, does not exhaustively query embedded Rust/OpenSSL/system components, and
is not proof of no vulnerabilities. Earlier findings for old pip/setuptools/wheel
are retained under `build/phase26/supply-chain/`. The new builder uses the preserved
pinned pip 26.3, setuptools 84.2.1 and wheel 0.48.0 wheels in isolated environments;
it does not silently upgrade the developer's environment.

## Signing and trust results

`signing-controls.json` records a real disposable Ed25519 archive-signature positive
control and corrupted-signature rejection. Test keys are generated in a temporary
directory and removed; none is a production release trust anchor. A separately
compiled benign executable passes local ad-hoc signature verification. No Apple
credentials were read, no production identity was provided, no notarization was
submitted and no Gatekeeper qualification is claimed. The operator procedure covers
manifest signing, Developer ID, hardened runtime, verification, notarization/status,
supported stapling and downloaded-artifact validation without inventing approval.

`native-current-check.json` validates the saved signatures at their recorded times
and rejects all three at the current time with `SIGNING_KEY_EXPIRED`. The precise
missing launch prerequisite is `build/phase26/native/vm-overlay.qcow2`. Rebuilding a
replacement would not restore the preserved host/boot/key binding, so it is not
silently substituted. Existing failed module-probe evidence remains unsigned.

## Independent readiness decisions

1. **Internal local use — qualified within the tested scope.** Passing installed
   workflow and regression evidence support macOS ARM64/CPython 3.13, deterministic
   recovery and optional supplied-key decryption. Native verification is unavailable.
2. **Authorized local research distribution — technically qualified, controlled
   handoff prepared.** Hash-verified package and pilot instructions exist. Recipient,
   artifact-permission and redistribution review remain required; no handoff occurred.
3. **Public macOS distribution — blocked.** No production signing/notarization,
   Gatekeeper qualification, independent clean Mac evaluation or final redistribution
   approval. Publishing source to GitHub does not satisfy these package gates.
4. **Native verified analysis on the current host — blocked.** macOS is not the
   attested Linux host; saved authority is expired and the VM overlay is missing.
5. **Hosted private beta — blocked.** No approved participants, current processing-host
   attestation or new operator/TLS/incident/retention acceptance evidence. No service
   was exposed.
6. **External research replication — prepared, not independently validated.** The
   original research packages/hashes are preserved; the local candidate and pilot
   guide are available. No unaffiliated researcher has executed this phase.
7. **Academic publication submission — not authorized/qualified by this phase.**
   Historical manuscript evidence is preserved, with restricted proofs/finite tests
   and model limitations unchanged. Independent review, permissions and submission
   authorization remain outstanding.

## Change and claim map

Release integrity maps to `scripts/verify_release.py`, its negative controls and
package inventory; installation maps to `scripts/phase26_release.py`,
`phase26_first_user.py` and installed workflow evidence. SDK compatibility maps to
`tests/test_phase26_release.py`. Storage confidentiality/publication maps to the
Crypto CLI and `test_phase25_security.py`/`test_phase26_release_security.py`.
Historical native evidence maps to `build/phase26/native/current/`; current rejection
maps to the final trust replay. `phase26_audit.py` reproduces inventories and bounded
signing controls. Final evidence hashes are recorded in `evidence-manifest.json`.
No historical scientific metric, model weight, or third-party artifact is rewritten.
