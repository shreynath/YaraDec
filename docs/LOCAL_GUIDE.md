# YaraDec local quick start — 0.5.0rc3

This release candidate is tested on Apple silicon macOS with Python 3.13. Core
recovery works offline and needs no model or cryptographic library. Windows and
generic Linux distribution are not qualified. The separate Linux native verifier
requires current operator-provisioned trust; it is not enabled by installation.

## Install from the supplied archive

Use the supplied verifier and an independently obtained SHA256 before extraction:

```sh
python3 verify_release.py release.zip --sha256 TRUSTED_SHA256 --extract new-directory
cd new-directory
```

The interpreter is a prerequisite, not bundled. Open a terminal in the extracted
directory, then run:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-index --require-hashes --find-links build-wheels -r build-wheels/requirements.txt
.venv/bin/python -m pip install --no-index --find-links wheelhouse 'yaradec==0.5.0rc3'
.venv/bin/yaradec diagnose
.venv/bin/yaradec capabilities
```

The core wheel also contains the SDK; no separate SDK download is necessary.
For optional cryptography, use the same offline wheelhouse:

```sh
.venv/bin/python -m pip install --no-index --find-links wheelhouse 'yaradec[crypto]==0.5.0rc3'
```

The included wheelhouse targets CPython 3.13/macOS arm64. Do not assume it works
on another platform. The `local-model` extra is declared but its large runtime and
weights are not bundled. Model use is experimental, opt-in and unnecessary for
all workflows below. Its tested negative results remain in the readiness report.

## Recover a benign example

```sh
.venv/bin/yaradec demo --output-dir demo
.venv/bin/yaradec decompile demo/demo.yarc --output recovered.yar
```

Open `recovered.yar` with any text editor. This direct command uses the same
bounded isolated worker as the production analysis path and emits nothing when
recovery is incomplete. For inputs with named namespaces or multiple embedded
artifacts, preserve their compilation mapping in a bundle:

```sh
.venv/bin/yaradec decompile INPUT --bundle recovered
```

The bundle manifest preserves namespace assignments. A reconstructed source
result is **not** a verified rule. `analyze`, `report`, and `export` remain
available when a durable machine-readable analysis record is required. The
lower-level `recover INPUT --output FILE` command remains available for trusted
research inputs. `legacy-recover INPUT --output-dir NEW_DIRECTORY` explicitly
selects experimental version-19 recovery; ordinary `decompile` and `analyze`
remain modern-only.

## Understand verification

`compare-artifacts ORIGINAL.yarc CANDIDATE.yarc` performs scoped static comparison
without loading either artifact in native YARA. To request the configured exact
verification of an analysis, run:

```sh
.venv/bin/yaradec analyze demo/demo.yarc --output results --verify exact
```

Without an accepted Linux validation environment this exits 2 and records
`ISOLATION_UNAVAILABLE`; recovery can still be inspected. There is no host-runtime
fallback. Compilation, structure, restricted proofs and finite scan observations
are separate evidence. A result with matching rule bodies is not automatically
whole-artifact equivalence. The historical `validate --trust-compiled` command is
only for self-compiled, trusted laboratory inputs, not an alternative for untrusted
files. Existing API and worker commands retain their documented interfaces.

## Inspect and decrypt a disposable test envelope

```sh
.venv/bin/yaradec crypto demo --output-dir crypto-demo
.venv/bin/yaradec crypto inspect crypto-demo/hybrid.json
.venv/bin/yaradec crypto decrypt crypto-demo/hybrid.json \
  --key-file crypto-demo/TEST-ONLY-private.pem --authorize --output plaintext.txt
cmp plaintext.txt crypto-demo/expected-BENIGN.txt
.venv/bin/yaradec crypto decrypt crypto-demo/tampered.json \
  --key-file crypto-demo/TEST-ONLY-private.pem --authorize --output rejected.txt
```

The authentic case returns `AUTHENTICATED`. The tampered case exits 2 and creates
no `rejected.txt`. The authorization flag declares that you may use that key on
that input; it is required for every decryption. Never reuse a demo key for real
secrets. Real key files must be local, owned by you and readable only by you.
Use `--ask-key-password` from a real terminal for encrypted private keys; passwords
and raw keys never belong on the command line. Both `yaradec crypto` and the existing
`yaradec-crypto` command call the same implementation.

Outputs are staged inside a private directory and published only after the full
write succeeds. Existing destinations are never replaced. Same-filesystem hardlink
support is required; unsupported filesystems fail without a partial destination.
An interrupted process can leave an owner-only staging directory; Python does not
guarantee memory erasure. AEAD authentication does not establish a sender's identity.
Raw RSA-OAEP and CBC require `--allow-unauthenticated`, remain visibly unverified,
and exit 3. Correct private-key RSA decryption is not a break of RSA.

Remove only the demonstration files you just created:

```sh
rm -rf demo results recovered crypto-demo
rm recovered.yar plaintext.txt
```

Keep real inputs, keys and saved results separate from this disposable workflow.

## Stable SDK boundaries

`yaradec.sdk` exposes API version 1: `identify(stream)`,
`analyze(path, output, verify="none")`, `compare(left, right)` and `capabilities()`.
These delegate to the existing bounded Core/Verify implementations. Existing imports
remain available, including `YaraDecClient`, `Job` and `Result` for the existing HTTP API. The optional `yaradec_crypto` SDK retains `inspect_artifact`,
`parse_envelope`, `transform` and `decrypt`. Its results never include a key and
exclude plaintext from their default representation; callers must avoid logging
the plaintext field themselves. Models are never called by recovery or decrypt.

Exit codes for the documented product commands: 0 completed operation; 1 core
input/storage/export error; 2 unsupported/incomplete or verification unavailable,
or crypto rejection; 3 explicitly requested unauthenticated crypto output. Inspect
status fields as well: exit 0 from analysis means rendering completed, not that
native verification succeeded. Run `COMMAND --help` for exact arguments.

## Remove the dedicated installation

Run `.venv/bin/python -m pip uninstall -y yaradec yaradec-crypto`, then remove only
the dedicated `.venv` to remove its remaining dependencies. No service is started by
installation. The first-user automation removes its own generated demonstration files.

## Correctable errors

`OUTPUT_EXISTS` requires a new destination. `PATH_NOT_FOUND` means an input or
destination directory is missing. `PERMISSION_DENIED` and `READ_ONLY_STORAGE`
require a readable input/writable destination. `STORAGE_FULL` requires free disk
space or quota. No plaintext is published on these failures. The CLI never prints
the underlying path-bearing exception. Wrong-key/authentication failures deliberately
do not distinguish secret-dependent causes: recheck the authorized key and envelope.
An unavailable native verifier requires current operator-provisioned Linux trust;
rendered source alone is not compiled or runtime-verified. Unknown formats/parameters
are rejected rather than guessed. Missing or invalid optional models do not authorize
model-generated source or decryption; deterministic recovery remains available.
