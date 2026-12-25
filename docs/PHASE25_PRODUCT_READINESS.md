# Phase 25 — Local product consolidation and release readiness

4 December 2026 (America/Chicago). Release candidate: YaraDec 0.5.0rc2 and optional YaraDec Crypto 0.1.1. Unpublished. This phase consolidates existing functionality; it introduces no new model training, public service, keyless RSA claim or third-party corpus distribution.

## Baseline and preserved evidence

The Phase24 audit verifies all 109 manifest entries and eight claim bindings. Its report, core/crypto source, tests, model records and existing package are preserved in a 194-file content-addressed baseline snapshot. Source revisions are SHA-256 inventories because the workspace has no Git metadata. Working source and documentation changed for this release; their prior bytes remain available through that snapshot. Historical build evidence and all model weight/tokenizer identities remain unchanged.

Phase24's 321 YARA tests, 87 crypto tests, six RSA OpenSSL interoperability cases, authenticated hybrid demo and clean installation retain their original scope. The Phase23/24 benign replication archives are included unchanged in the new release. The Mailstrix development-exposed source-rendering/exact-compilation results, complete rule-body classification, restricted proofs and finite observations remain separate from whole-artifact equivalence, which is inconclusive. Version-19 recovery remains experimental: six PackGenome artifacts are byte-identical only after adaptation, from one publisher; two remain incomplete. No newly qualified external user, operational holdout or unaffiliated replication is claimed.

## Architecture and compatibility

**Core** is the original deterministic engine and bounded production runner. The dependency-free `yaradec` wheel provides both the CLI and SDK. Existing `detect`, `analyze`, `recover`, `report`, `export`, `legacy-recover`, API and worker interfaces remain available. New installed `demo`, `diagnose` and `capabilities` commands remove the need for development paths during onboarding. `research-status` now reports the current capability declaration rather than an obsolete 0.1.0 milestone description.

**Verify** keeps compiler acceptance, independent static comparison, restricted proof and native runtime observations separate. `compare-artifacts` never native-loads either input. `analyze --verify exact` requests the existing attestation-gated verification path and returns an explicit unavailable status when no accepted environment exists. Existing research-only `validate --trust-compiled` remains restricted to a user's explicitly trusted, self-compiled laboratory fixtures; it is not the product path for untrusted artifacts.

**Crypto** remains its own package. The optional `yaradec[crypto]` extra installs it; `yaradec crypto` delegates to exactly the same implementation as `yaradec-crypto`. No cryptographic primitive is duplicated in the Core SDK or CLI. `yaradec.sdk` adds a version-1 facade for `identify`, `analyze`, `compare` and `capabilities`, delegating to established implementations. Existing HTTP client classes (`YaraDecClient`, `Job`, `Result`) are preserved; their syntax trees match the Phase24 snapshot. A compatibility test exercises the original client request and return contract. An interim facade replacement was corrected before the final build. Optional local-model dependencies are declared as an extra, but no model is loaded by recovery, diagnosis or decryption.

The installed capability matrix is `yaradec.data/capabilities.json`, exposed by `yaradec capabilities` and the SDK. It distinguishes version-21 layouts tested with 4.5.2/4.5.8, explicitly selected version-19 recovery against 4.2.0, supported pattern families, module references, unknown producer versions, rendering, compilation, structural/proof/runtime evidence and known ambiguities. The production `analyze` adapter remains modern-only; it does not silently adopt legacy offsets.

## Cryptographic security audit

Every supported decryption branch was reviewed. RSA-OAEP uses the maintained library with explicit SHA256/384/512 hash and MGF1 selection, exact supported key sizes and ciphertext lengths, password-aware private-key loading and generic wrong-key/padding failure. Tests now cover all nine OAEP/MGF hash combinations at 2048 bits, all supported RSA sizes, labels, malformed keys, truncated ciphertext and wrong keys. Raw OAEP padding validity never establishes sender authenticity or verified plaintext.

AES-128/256-GCM and ChaCha20-Poly1305 enforce key lengths, 12-byte nonces and 16-byte tags, bind AAD and release no plaintext before the maintained library authenticates the complete ciphertext. Hybrid envelopes unwrap a key using OAEP and then require payload AEAD authentication. Legacy CBC remains an explicit opt-in with an unauthenticated label and exit code 3. Supported operations and limits are carried forward in the capability matrix; the largest newly tested authenticated payload is 1 MiB, while the input-size cap is 16 MiB. A limit is not a claim that every size/format combination was independently tested.

Two concrete defects were resolved:

- Previously a destination file was visible during writing. Output is now staged in a private mode-0700 directory, written to a mode-0600 inode, flushed and synced, then atomically published by a no-overwrite hardlink. Tests observe that the destination is absent until the full content exists, simulate a flush failure, and reject preexisting/symlink destinations. This requires same-filesystem hardlinks; unsupported filesystems fail closed.
- Interactive passphrase input could use `getpass`'s echo fallback in a nonterminal. The CLI now requires a real terminal and treats that fallback warning as rejection. A piped secret sentinel is not echoed and creates no plaintext file.

Keys/passphrases are not process arguments. Exceptions returned by crypto operations contain fixed status codes, not library messages or key/plaintext values. Temporary files are private and normally cleaned; process crashes can leave owner-only staging files. Python/OpenSSL memory copies cannot be reliably erased. The model boundary accepts enumerated public facts, lengths and evidence IDs, not raw keys or plaintext. No crypto HTTP endpoint was added, so existing API error responses do not gain secret-bearing crypto inputs. Evidence bundles omit all private-key files and model weights. These checks are an internal audit, not an independent penetration test or protection against administrators/compromised processes.

## Independent interoperability and regression execution

Fresh OpenSSL CLI interoperability passes both directions for RSA-2048, 3072 and 4096 with distinct OAEP/MGF hashes. A separately compiled OpenSSL C EVP harness passes encryption-to-SDK and SDK-to-decryption checks for AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, plus tamper rejection with no output. The system OpenSSL is 3.6.3; cryptography's bundled OpenSSL is 4.1.1. These are separate entry points/builds, not independent mathematical proofs. All keys and messages are explicitly benign controls.

The complete YARA/PostgreSQL suite passes **330 tests**, including all nine service integration tests; the complete cryptographic suite passes **108 tests**. No tests are counted as passed by skipping. The existing Starlette/httpx deprecation warning remains. Ruff and mypy cover both distributions; the type check covers 94 source files. Fourteen directed independent structural-comparator mutations are detected or rejected. The optional 7B model loads and produces a gated proposal under OS network denial; its invalid proposal returns deterministic fallback without any decryption.

Fresh pinned upstream suites pass **17/17** for 4.5.2, **19/19** for 4.5.8 and **15/15** for 4.2.0. The historical 4.2.0 process-scanning failure is still documented; this run uses the known required disk-backed storage. Initially Docker was stopped; after starting the existing installation, a test-harness target was found to be unavailable and corrected to rerun the actual tests. Those initial failures are retained separately. No test was removed or skipped. These trusted compiler laboratory regressions do not authorize processing untrusted native rule arenas.

The first clean workflow exposed a macOS compatibility failure: the memory monitor invoked the privileged system `ps` executable, which the OS offline policy rejected. It now queries read-only process accounting directly through libproc. Accounting errors and excess memory both terminate the worker without caching success; focused regression tests cover both cases. The original failed release log is retained as `release-first-attempt.log`.

## Current native-verification boundary

The existing Linux VM is stopped, and the prior signing authority expired at **2026-12-04 22:02:11.906317 UTC**. All four archived signed runtime records verify at their historical observation time and reject current authorization with `SIGNING_KEY_EXPIRED`. No expiry, boot binding, trust policy or image identity was weakened or extended. Fresh isolation probes and untrusted native runs are **blocked**, not passed. Starting desktop Docker for trusted regression tests is not an attested native environment.

The product diagnostic is intentionally offline and does not infer authorization from an installed Docker binary or saved signature. The clean first-user workflow explicitly exercises `ISOLATION_UNAVAILABLE` and exit code 2. Resuming native validation requires an operator-provisioned valid signing/trust lifecycle, the actual Linux host/boot/image/runtime binding and fresh isolation evidence before admitting jobs.

## Distribution, dependencies and user experience

The versioned offline release contains reproducible Core and Crypto wheels, a source ZIP, the user guide, capability matrix, SHA-256 manifest, hash-pinned installation requirements, dependency/license inventory and CycloneDX 1.6 SBOM. The SDK is shipped in the Core wheel. Model runtime/weights and service deployment dependencies are not silently added to ordinary recovery installations. Full API/worker regression testing uses the existing development service environment; this CLI release does not newly qualify a hosted service installation.

The wheelhouse is tested on **CPython 3.13 / Apple silicon macOS**. Its CFFI/cryptography wheels are platform-specific. No Windows, generic Linux or arbitrary Python-version compatibility is claimed. The source declares the existing Python minimum, but other environments need their own dependency resolution and testing. License declarations and bundled notices are inventoried; preparing them is not publication approval or a legal audit.

A clean environment first installs Core alone and confirms Crypto and MLX are absent. It then installs the optional package and test dependencies from the included wheelhouse with hashes and networking disabled. The installed first-user workflow runs diagnosis, exports the bundled project-authored YARA fixture, identifies it, recovers source, inspects status, exports source files, observes blocked native verification, creates a disposable cryptographic demo, inspects the envelope, decrypts it with explicit authorization, compares benign plaintext, rejects tampering, rejects overwrite and deletes all generated files. It uses no development paths, undocumented environment variables or model weights. Crypto tests also run against the clean installed wheel with networking disabled.

Two wheel builds and two source/release archive builds are checked for byte identity. `release-check.json` records the actual result and final hashes. The release's external claim map binds its archive after packaging to avoid circular hashes. The embedded Phase23/24 research bundles preserve historical experiment scope and cannot authorize another host.

## Model contribution and scientific manuscript

No new model training or benchmark selection occurred. Phase24's adapter and 7B model both failed the raw closed-schema contract on the 28-case final workflow set and the separate parameter diagnostic. Post-hoc fence removal is still only diagnostic; it does not improve the trusted recovery result. Deterministic fallback is the only accepted output of the Phase25 loading smoke. Models remain disabled by default, with no verified incremental semantic recovery or reliable abstention claim.

The manuscript adds the consolidation/security/distribution results without rewriting historical metric values. Development-exposed Mailstrix, frozen research cohorts, PackGenome post-adaptation results, controlled compiler/crypto fixtures and synthetic model evaluation remain separate categories. An unpublished, inspectable package supports independent reproduction; execution by an unaffiliated researcher remains outstanding.

## Separate readiness decisions

- **Local research release:** technically ready as an unpublished candidate within the documented subsets; historical and new evidence are inspectable.
- **Offline CLI distribution:** technically ready for the tested macOS arm64/CPython3.13 configuration, with completed clean onboarding and deterministic packaging. Publication remains unrequested.
- **Cryptographic package distribution:** technically ready as an experimental local supplied-key package, with the recorded hardening and finite interoperability tests. No keyless decryption or independent security certification.
- **Native verification deployment:** blocked by expired signing authority and unavailable approved runtime; fresh host-specific qualification is required.
- **Hosted private beta:** not approved. Operator configuration, actual approved participants, incident/retention procedures and service security review remain necessary; no external users are invented.
- **Academic submission:** manuscript and local replication are ready for technical review, not automatic submission. Unaffiliated replication, stronger untouched operational generalization, owner/license review and explicit submission authorization remain outstanding.

## Actionable remaining work

Renew and qualify native trust through the operator's proper signing lifecycle; test any additional target platform before claiming it; obtain independent security/reproduction review; and obtain explicit authorization before publication, hosted deployment or external artifact disclosure. Unsupported formats/graphs and weak model semantics remain explicit scope restrictions rather than reasons to add unrelated features.

## Outcome accounting

Final automated suites have zero failures and zero skipped tests on the qualified host. Earlier failures (Docker unavailable, an unavailable upstream harness target, and the first offline workflow memory-monitor failure) are retained as resolved attempts. Fresh native isolation probes and native verification deployment remain blocked by expired trust and the unavailable approved runtime; they are not counted as passing or skipped tests. Independent external replication and other platform qualifications remain unperformed. The current report, claim map and evidence manifest must be read together with `release-check.json`.
