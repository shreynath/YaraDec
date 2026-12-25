# Phase 24 — Optional cryptographic analysis and supplied-key decryption

Research record, 4 December 2026. Local, unpublished, experimental. Evidence is under `build/phase24/`. This work implements authorized decryption with ordinary vetted cryptography; it does not crack RSA-2048 or turn a language model into a cryptographic primitive.

## Preserved baseline

The Phase23 baseline verification checks 664 evidence files, 52 claim bindings and the existing base/adapter/tokenizer hashes. A source-only archive and the prior manuscript are retained under `baseline/`. All existing `src/yaradec` implementation files remain unchanged. Modern 4.5.2/4.5.8 recovery, experimental v19 recovery, the API/CLI, Mailstrix/PackGenome evidence and historical benchmarks retain their previous scope. Mailstrix whole-artifact equivalence remains inconclusive; six of eight PackGenome post-adaptation artifacts remain byte-identical; none becomes a new untouched holdout.

The new distribution is `packages/yaradec-crypto`, version 0.1.0. Its dependency on cryptography is confined to that package. Installing/running YaraDec does not require this package, MLX or model weights. The replication check first installs YaraDec alone and exercises its CLI before installing the optional package.

## Format support matrix and boundaries

`format-support.json` records the machine-readable matrix. The supported rows are:

- **PEM/DER RSA public/private containers:** maintained-library parsing, including PKCS#1 and PKCS#8, encrypted PKCS#8 recognition and supplied-password loading. Metadata includes key kind and size, never key bytes. Encrypted containers without passwords remain unknown internally.
- **X.509:** certificate structure, public-key type/size and signature OID. Parsing is not certificate-chain, revocation or identity validation.
- **RSA-OAEP:** explicit project envelopes, with 2048/3072/4096-bit supplied private keys, declared SHA256/384/512 OAEP and MGF1 hashes and label. Raw ciphertext alone has no detectable OAEP parameters. SHA-1 and PKCS#1-v1.5 encryption are unsupported.
- **AES-GCM:** A128GCM/A256GCM with exactly 12-byte nonces, 16-byte tags and explicit AAD. Authentication must succeed before plaintext is released.
- **ChaCha20-Poly1305:** C20P with a 32-byte key, 12-byte nonce, 16-byte tag and AAD; the same fail-closed release rule applies.
- **Hybrid:** RSA-OAEP key unwrap followed by AES-256-GCM payload authentication in the project envelope. The decrypted content key is not logged, retained in evidence or sent to a model.
- **JWE compact:** exactly protected `alg` and `enc`; `dir` or `RSA-OAEP-256`, with A128GCM/A256GCM. The original encoded protected header is authenticated as AAD. Unimplemented headers, compression, critical extensions and remote key references are rejected. This is a deliberately restricted subset, not general JOSE support.
- **Legacy AES-CBC:** A256CBC-PKCS7 with explicit IV. It lacks authentication. Both CBC and raw RSA-OAEP require a separate unauthenticated-output opt-in, return an unauthenticated status and CLI exit code 3, and never claim verified plaintext. OAEP padding validity does not authenticate a sender or establish message integrity.
- **OpenPGP:** bounded definite-length packet framing and armor-header recognition only. Framing is tentative, not full packet semantics, integrity validation or decryption. Partial/indeterminate lengths are unsupported.
- **OpenSSL Salted__:** header recognition only; cipher/KDF parameters are not inferred.
- **Base64/hex/gzip:** explicit deterministic decoding or bounded decompression. Hex may be a digest or arbitrary encoding; it is not identified as a hash from length alone. No entropy-based algorithm guess, hash reversal or recursive auto-decoding is performed.

The custom `yaradec.crypto/v1` format is a project interchange format, not a newly standardized cipher. Its exact fields and supported parameters are documented in the optional package README. Raw RSA and CBC are compatibility paths; authenticated hybrid envelopes are the demonstrated RSA-backed file workflow.

## API, CLI and authorization

The SDK exposes `inspect_artifact`, `parse_envelope`, `transform` and `decrypt`. `decrypt` requires `authorized=True` on every call. Missing keys yield `KEY_REQUIRED`; unsupported formats/parameters and failed authentication yield no plaintext. There is no key guessing, key search, password-cracking loop or hidden padding fallback.

CLI examples:

```sh
python -m pip install ./packages/yaradec-crypto
yaradec-crypto inspect artifact.json
yaradec-crypto analyze benign_example.py
python scripts/phase24_demo.py --output NEW_DEMO_DIRECTORY
yaradec-crypto decrypt NEW_DEMO_DIRECTORY/hybrid.json \
  --key-file NEW_DEMO_DIRECTORY/TEST-ONLY-private.pem --authorize \
  --output NEW_PLAINTEXT_FILE
```

Private-key passwords use an interactive hidden prompt, never argv. Key files must be owned by the current user, private to that user and regular files; symlinks are rejected. Outputs are exclusively created with mode 0600 and never overwrite existing files. The CLI prints status only, not plaintext. Test keys are generated locally in a private demonstration directory, visibly marked TEST-ONLY, and excluded from replication/evidence archives.

The user's RSA-2048 follow-on is already exercised by the supplied-key API, the authenticated hybrid demonstration and independent CLI interoperability tests. Processing an external RSA-2048 artifact would still require its authorized private key and exact envelope/padding metadata. No claim of keyless decryption is made.

## Deterministic analysis and YARA integration

Static Python analysis resolves a bounded subset of imported cryptographic API references in straight-line module statements. It records canonical API names, source line numbers/hash, observed literal lengths, relevant key size/tag size and encryption/decryption references. An observed literal nonce is a configuration concern requiring reuse investigation, not proof of repeated use or an exploitable vulnerability. CBC is identified as lacking authentication, not as a broken block cipher. No arbitrary program execution or general native-code decompilation occurs.

Text/YARA indicators remain detection references, never evidence that a program actually executes the named API. Optional `yaradec-crypto yara INPUT` delegates recovery to the existing deterministic YaraDec pipeline, including its established pattern transformation logic. The new package does not ask a model to invert XOR or decode Base64. A controlled modern fixture recovers all four rules through that integration; no arbitrary encrypted artifact is described as a YARA compiled ruleset.

## Correctness and independent checks

The cryptographic suite covers supplied-key RSA at all three sizes, matching and mismatched OAEP/MGF hashes, labels, corrupted/truncated ciphertext, wrong keys and encrypted-key passwords; all supported AEAD modes; wrong tags/nonces/keys/AAD; authenticated JWE headers; hybrid envelopes; legacy integrity labels; malformed formats; duplicate fields; size limits; model secret boundaries; and CLI output/permission behavior. It also exercises 512 deterministic malformed byte inputs and malformed JSON field types.

Known-answer controls include the NIST-published AES-GCM Examples 1 and 2, additional common GCM vectors, and RFC8439 section 2.8.2. An initial RFC test transcription omitted two AAD bytes; the failed test was retained and corrected against the published vector, not by changing cryptographic acceptance. Initial format tests also found that counting four period bytes could misclassify DER as JWE; recognition now requires the actual ASCII compact syntax and has a regression control.

The independent OpenSSL CLI encrypts for this SDK and decrypts SDK-generated RSA ciphertext at 2048/3072/4096 bits, with SHA256 OAEP and SHA384 MGF1: six interoperability cases pass. These are different API paths, not independent mathematical implementations. Ephemeral interoperability private keys are removed. The RSA-2048/AES-256-GCM CLI demo authenticates and equals the expected benign bytes.

Engineering records show 321 existing PostgreSQL-backed tests, no skips, and 87 tests in the separate cryptographic suite. The existing Starlette/httpx deprecation remains a warning. Ruff covers the original and optional code; mypy checks 83 original and seven optional source files. Exact compiler evidence remains the preserved Phase23 17/17, 19/19 and disk-backed 15/15 records; Phase24 changes no YARA/compiler/runtime implementation and does not relabel those upstream runs as fresh Phase24 executions.

## Local model evaluation

The existing Qwen2.5-Coder-1.5B adapter is unchanged. A quantized Qwen2.5-Coder-7B-Instruct model was acquired at revision `019cc73c45c770444708a6dd8690c66243cc5c80`; the model card declares Apache-2.0. Weight SHA-256 is `56a3d94706833f753e6c6b47ea57af8ef638cd8cc1d74eca1142ba640b26060e`. Acquisition used the network; all inference used local model files and offline Hugging Face/Transformers settings. The separate parameter diagnostic and the installed optional SDK smoke also ran with OS-level network denial, whose denial check is recorded.

The primary frozen benchmark contains ten validation and 28 final records across algorithm identification, workflow explanation, orchestration, configuration review and YARA indication. It accepts only public enum/length/boolean facts and evidence IDs. This evaluates selection and interpretation of supplied facts, not discovery from arbitrary binaries. Exact duplicate requests were removed before freezing. Templates/families recur across splits, so it is not independent task-family generalization. No prompt or checkpoint was selected using final outputs.

On 28 final records, the adapter produces nine JSON-parsable strings and zero closed-schema outputs; 19 responses hit the token limit. The 7B model produces zero raw JSON/closed-schema outputs, mostly fenced JSON. Both have zero strict accepted assessments. Deterministic rules match all 28 hand-specified targets, including six abstention targets. The hybrid gate falls back deterministically on all 28; there are zero incorrectly accepted model proposals and zero incremental recoveries. Invalid-schema outputs are failures, not correct abstentions or evidence of zero unsupported reasoning.

Fence removal is reported only as a post-hoc diagnostic. For the 7B model it yields 28 closed-field objects but zero completely correct assessments: algorithm fields match in 20, workflows in 15, actions in nine, findings in 18 and evidence lists in 25. Its wrong assertions remain unaccepted. This diagnostic is not raw compliance or a production postprocessor.

A separately frozen 20-case API/parameter diagnostic covers algorithm names, key bits, nonce/tag lengths, differing OAEP/MGF hashes, unknown parameters and detection-only references. Neither model supplies a raw compliant result. The adapter truncates all 20. After diagnostic fence removal, 7B matches nine complete targets, 14 algorithm fields, 17 key-size fields, 19 nonce fields, 17 tag fields, and both hash fields in all 20. Five nonabstaining answers are wrong. This does not justify adopting the model or replacing deterministic parameter inspection.

On the first benchmark, model-object load times are 0.599 seconds (adapter) and 1.559 seconds (7B); median generation latency is 1.306 and 1.821 seconds. MLX peak allocation is 1,810,015,336 and 4,894,323,604 bytes. These are fresh model loads with OS caches not purged, not disk-cold load benchmarks or total system memory. Process RSS is recorded separately. Inference uses a 10-GiB MLX limit and a 256-MiB cache on the existing 24-GiB M4 Pro. No training, cloud inference or paid resource was used.

Optional SDK/CLI model integration is opt-in, sends only closed public facts, returns deterministic fallback on invalid or unsupported proposals, and cannot execute a decryption operation. The 7B model is not the default. No specialization/fine-tuning is justified by measured incremental value; a specialized-model result is explicitly NOT_RUN, not counted as successful.

## Security, reproducibility and readiness

Inputs are capped at 16 MiB, key containers at 64 KiB and code analysis at 256 KiB/20,000 AST nodes. Decompression rejects overflow/trailing members. No network APIs are imported by the package. Secret-bearing values are omitted from result representations, model requests and logs. Python/OpenSSL copies cannot be reliably zeroized; local administrators, compromised processes, backups and swap are outside the protection claim. Explicit authorization is a user declaration, not proof of legal ownership. This local research CLI is not a network decryption oracle or a multi-user service.

All four unchanged YARA runtime images pass current boot/image/runtime/expiry checks, and negative bindings remain rejected. The existing expiry remains 4 December 2026, 22:02:11.906317 UTC. The historical isolation probes are retained; no new runtime/image change requires replacing them. Cryptographic operations do not native-load untrusted YARA arenas or borrow an unrelated image's authorization.

The unpublished replication bundle includes source, tests, frozen model inputs/outputs, protocol and dependency identities, benign demo generation, support matrix, documentation and evidence summaries. It excludes model weights, third-party rule corpora, production secrets and all private-key files. Clean installation first proves the original YaraDec remains independently usable, then installs and tests the optional package offline. Wheel hashes and platform-specific dependency wheels describe the measured macOS arm64 environment; other platforms require their own dependency resolution and testing. The final external claim map binds the ZIP without a circular internal hash.

Readiness is separate: supplied-key cryptographic operations are experimentally tested within explicit parameters; format coverage and static code analysis are partial; local model semantic reliability remains inadequate; keyless RSA-2048 decryption is unavailable; publication and hosted-service deployment have not occurred. Independent external security review, broader formats, richer program analysis and operational hardening remain future work. There is no universal crypto-identification or arbitrary decryption claim.

## Primary references

- [cryptography AEAD APIs](https://cryptography.io/en/stable/hazmat/primitives/aead/) and [RSA APIs](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/rsa/), measured version 51.0.1.
- [NIST AES-GCM examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf).
- [RFC8439](https://www.rfc-editor.org/rfc/rfc8439), section 2.8.2.
- [RFC7516 JWE](https://www.rfc-editor.org/rfc/rfc7516) and [RFC7518 algorithms](https://www.rfc-editor.org/rfc/rfc7518).
- [Quantized model card](https://huggingface.co/mlx-community/Qwen2.5-Coder-7B-Instruct-4bit) with frozen revision and file hashes in the acquisition record.
