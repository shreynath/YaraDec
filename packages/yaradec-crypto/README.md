# YaraDec Crypto (experimental, optional)

A separately installed offline package. Existing YaraDec recovery has no dependency on it.
Install with `python -m pip install ./packages/yaradec-crypto`.
Use `yaradec-crypto inspect INPUT` or `yaradec-crypto analyze SOURCE.py`.
Inspection reports metadata only. Raw ciphertext has no inferred algorithm.

`yaradec-crypto decrypt ENVELOPE --key-file KEY --authorize --output NEW_FILE`
requires explicit authorization for each input/key and an owned, private (0600) key file.
Encrypted private keys use `--ask-key-password`; never place passwords or keys on argv.
No external key discovery, network, key cracking, or model inference occurs.
Output files are created exclusively with mode 0600. Plaintext is never printed or logged.

Supported envelopes: strict `yaradec.crypto/v1` JSON or JWE compact with exactly protected
`alg` and `enc` fields. JWE supports `dir` and `RSA-OAEP-256` with `A128GCM`/`A256GCM`.
Other headers, compression, critical extensions and unprotected key references are rejected.
JSON uses canonical Base64. Fields: `schema`, `alg`, `ciphertext`; GCM/ChaCha additionally
`nonce`, `tag`, `aad`. Supported algorithms are A128GCM, A256GCM and C20P, with 12-byte
nonces and 16-byte tags. `RSA-OAEP` requires `oaep_hash`, `mgf_hash`, `label` (Base64);
SHA256/384/512 and 2048/3072/4096-bit private keys are supported. `RSA-OAEP+A256GCM`
adds the GCM fields and `wrapped_key`. No parameters are guessed or substituted.

AEAD outputs are released only after authentication. Authentication does not establish
sender identity. Raw RSA OAEP validates padding but cannot prove sender identity or
message integrity. `A256CBC-PKCS7` requires `iv` and lacks authentication. Both raw RSA
and CBC require `--allow-unauthenticated`; output is explicitly UNAUTHENTICATED and the
CLI returns 3, never authenticated-success exit 0. Wrong keys/tags/padding return no bytes.
Prefer an authenticated hybrid envelope for RSA-backed file decryption.

PEM/DER keys and X.509 are parsed with cryptography; certificates are not trust-validated.
OpenPGP support is bounded packet framing or armor header recognition only, with no decryption.
OpenSSL Salted__ has unspecified cipher/KDF and is not automatically decrypted.
Hex/Base64 ambiguity is reported; hashes cannot be reversed. `decode --encoding` supports
explicit Base64, hex and bounded single-member gzip. These are not decryption.
`yara INPUT` optionally uses the installed YaraDec deterministic engine, including existing
pattern transformations. Cryptographic names in YARA are detection indicators, not executed APIs.

Python analysis is limited to straight-line static API references, with source hashes and
line numbers. A literal nonce is an observed configuration concern, not proven reuse or an
exploitable vulnerability. General native-code decompilation is outside this package.

Inputs are capped at 16 MiB, key containers at 64 KiB and source analysis at 256 KiB.
Python/OpenSSL may retain temporary copies; reliable memory zeroization is not promised.
Run on a trusted single-user machine. Filesystem permissions do not defeat an administrator,
compromised process, backups, or swap. This CLI is not a multi-user service or decryption oracle.
Do not send raw key material or plaintext to any language model. Test/demo keys are disposable
and generated locally; do not use them to protect real data. No package is published.

Optional model proposals: install `.[local-model]` on Apple Silicon, then use
`yaradec-crypto explain PUBLIC_FACTS.json --model-directory LOCAL_MODEL_DIRECTORY`.
The closed public-fact schema in `yaradec_crypto.assistant` rejects key/plaintext fields.
Only enumerated algorithm indicators, numeric lengths, booleans and evidence IDs are accepted.
The model is not invoked by decrypt. Its response must pass the deterministic evidence gate;
otherwise the CLI returns the deterministic assessment. No action is executed from a proposal.
The measured 7B model is not adopted as a default: strict outputs failed the recorded tests.

Generate disposable demonstration files and test keys with
`python scripts/phase24_demo.py --output NEW_DEMO_DIRECTORY` from the project or replication kit.
The generated private key is mode 0600 and explicitly TEST-ONLY. It is not included in the
replication archive. The SDK is `from yaradec_crypto import decrypt, inspect_artifact`;
`decrypt(envelope_bytes, key=local_key_bytes, authorized=True)` returns a result with a
non-printing plaintext field. Callers must also avoid logging that field themselves.

Dependencies: cryptography 51.0.1 (Apache-2.0 OR BSD-3-Clause), optional MLX-LM 0.32.2 (MIT).
Model weights are separate, never shipped. The evaluated Qwen 7B model declares Apache-2.0.
The dependency lock/wheel hashes in the research bundle describe the measured environment;
this experimental release makes no claim of security certification or universal compatibility.

Phase25 (0.1.1) hardening: output bytes are staged in a mode-0700 directory, flushed
and synced, then published by a no-overwrite hardlink. Existing or symlink destinations
are rejected. Failures before publication leave no partial destination. Interrupted
processes may leave owner-only staging files; memory erasure is not guaranteed.
Password prompts require a real terminal and reject getpass echo fallback.
With the core installed, `yaradec crypto` delegates to this same CLI.
`yaradec-crypto demo --output-dir NEW_DIRECTORY` creates disposable test keys and
authentic/tampered envelopes without repository scripts.
