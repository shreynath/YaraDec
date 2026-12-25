# Phase 19 exact validation

## Result

Mailstrix is source-rendered. It is not compile-verified, not structurally compared after recompilation, not runtime-verified, and not fully accepted.

The exact YARA 4.5.2 compiler was built and its own test suite passed. The Mailstrix artifact and the recovered source were not given to that compiler. This machine has Docker with `runc` only. It has no `runsc`, and the attestation on disk is a YARA 4.5.8 gVisor record for a different Linux host. Ordinary Docker is not a new attestation. Native compilation and native scanning of this untrusted ruleset stay blocked.

No model was trained.

## Frozen Phase 18 baseline

`build/phase16/public-first-pass.json`, `build/phase17/mailstrix-recovery.json`, and `build/phase17/mailstrix-independent.json` were not modified. The Phase 18 implementation hash was recomputed before this phase's source edits and matched the Phase 18 report.

| Item | Value |
|---|---|
| Implementation hash | `62673a1a58296bbe1628cf6c00df08ccac5fc8aa629e0c0d7ac2575768af333e` |
| Files in that hash | 236 (`src`, `tests`, `scripts`, `configs`, `pyproject.toml`) |
| Hash method | SHA-256 over sorted paths, each followed by a NUL and the SHA-256 of the file |
| Excluded from that hash | docs, caches, `build/`, and names containing `phase19` |
| Artifact SHA-256 | `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700` |
| Artifact size | 53,811,513 bytes |
| Bundle manifest SHA-256 | `966732c3f5256d46e4aacaf0b6900432ccc9d67d59905f9582d293a26510d3de` |
| Phase 18 test compiler | yara-python 4.5.4 |
| Phase 18 exact compiler | not built |
| Record | `build/phase19/phase18-baseline.json` |

After the Phase 19 files and one mypy narrowing in `patterns/decoder.py`, the same method over 240 files (the set above plus `docker/Dockerfile.yara-4.5.2`) is `2c920aad0d4e35c3192984257390f9766b73f4a4a6e2fae6995f5a9381652b2d`.

## A. Source integrity

A fresh parse of the artifact, without libyara, reproduced the Phase 18 counts.

| Property | Value |
|---|---|
| Relocations | 1,839,584 |
| Rules | 16,093 |
| Strings | 89,288 |
| Condition instructions | 461,402 |
| Namespace records | 2,507 |
| Namespaces that contain a rule | 2,445 |
| Namespace records with no rules | 62 |
| Bundle files on disk | 2,445 |
| Bundle bytes | 23,220,268 |
| Manifest file-hash mismatches | 0 |
| Rules summed from the manifest | 16,093 |
| Extra or missing bundle files | 0 |

The Phase 18 report's 23,239,241 byte figure included a stale duplicate file that is no longer in the directory. The manifest hashes match the files that remain.

The 62 namespace records without rules are filename-shaped names. None is empty and none is `default`. The bundle does not drop them: `build/phase19/static-audit.json` lists every name. No rule opcode in this file targets a rule outside its own namespace, so those 62 records are unreferenced by rule bindings. They still occupy the namespace table. A later structural comparison of namespace count has to account for them. Empty source files were not invented.

Imports recovered with the bundle, unchanged: dotnet, pe, hash, math, console, elf, string.

### Externals

Types come from the 24-byte external records (`int32` type, 8-byte value, identifier reference). They were not inferred from the names.

| Identifier | Type code | Serialized value |
|---|---|---|
| filepath, filename, extension, filetype, file_type, owner | 4, string | one shared `SZ_POOL` slot at offset 9; the C string there has length 0 |
| VBA | 2, integer | int64 0; the value slot is not a relocation |
| (terminator) | 0 | null sentinel |

These are the values stored in the compiled file. They are not a record of a later scan-time environment. Defining the same placeholders at recompilation would match these slots and still would not prove that the publisher scanned with those values. Directed comparisons, if a sandbox is later available, need to vary the assignments and record each one.

### Rule references

`OP_PUSH_RULE` carries the target rule index. Phase 18 counted 8 expression references whose names also exist in another namespace. This phase found those 8 `OP_PUSH_RULE` sites, plus 14 `OP_MATCH_RULE` sites with the same name-collision property. All 22 indexes point at a rule in the referencing rule's namespace. Cross-namespace bindings: 0. Unresolved indexes: 0.

A bare identifier is the binding the compiler recorded, provided each file is compiled in its original namespace. Flattening the bundle into one namespace could bind a different rule of the same name. The rendered source was not rewritten.

A trusted two-namespace fixture (`alpha.yar` rule `shared` referenced by `uses_shared`, and `beta.yar` rule `shared`) reproduces that local binding under yara-python 4.5.4 and under the 4.5.2 harness below. The regression is `tests/test_namespace_refs.py`.

## B. Compilation

### Exact 4.5.2 compiler

Built from tag `v4.5.2`, commit `688268d83983a0d61bb68ef3d8dfd28102b7d1b4`, in image `yaradec-yara:4.5.2`.

| Identity | Value |
|---|---|
| Image id | `sha256:b5d0493ef09a3e303a983ae187e12ea152c32448f2a2ce620304d5c51e09611d` |
| Base | `ubuntu:24.04` `sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b` |
| Configure | `./configure --enable-magic` |
| Compiler | gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0 |
| Container | Linux 7.0.14-linuxkit aarch64 |
| `yara` and `yarac` | both print `4.5.2` |
| `yarac` SHA-256 | `272174d8bc2c2829a0cedcb4337234eac87efacc328f6d7fad711cc720315a91` |
| `libyara.so.10` SHA-256 | `deb856a4b8740f6d75b0ceaadd99fa5d476ab5104159a236204d624576ef86eb` |
| Link | `ldd` resolves `libyara.so.10` to `/usr/local/lib/libyara.so.10` inside the image |
| Modules compiled | console, dotnet, elf, hash, magic, math, pe, string, time, and the tests module |
| Upstream `make check` | 17 passed, 0 failed, 0 errors, 0 skipped |
| Docker runtime on this host | `runc` 1.5.2 only |

The 4.5.8 image and toolchain were not replaced. The host has no `yarac` on `PATH`. yara-python 4.5.4 remains the test compiler for the Python suite.

`libyara/include/yara/compiler.h` at this commit declares `yr_compiler_create`, `yr_compiler_set_callback`, `yr_compiler_add_file`, `yr_compiler_add_string`, `yr_compiler_define_integer_variable`, `yr_compiler_define_boolean_variable`, `yr_compiler_define_float_variable`, `yr_compiler_define_string_variable`, and `yr_compiler_get_rules`. `yr_compiler_add_file` takes the namespace as an argument. The harness is `scripts/phase19_nscompile.c`. It passes that argument and does not insert namespace syntax into the source. SHA-256 of the harness source: `1431c69969bd902136243f4797ca1f98b4ec628fabe6857e9784adaac340b38e`.

### What was compiled

A trusted fixture only: two files, namespaces `alpha.yar` and `beta.yar`, three rules, zero diagnostics. The saved arena's only `OP_PUSH_RULE` binds `alpha.yar:uses_shared` to `alpha.yar:shared`.

Mailstrix stages were not run:

| Stage | Result |
|---|---|
| A, representative Mailstrix rules | not run |
| B, namespace groups | not run |
| C, dependency groups | not run |
| D, full bundle | not run |

Submitted Mailstrix rules: 0. Compiled Mailstrix rules: 0. Failed Mailstrix rules: not observed, because the compiler was not invoked on that source. There is no compiler warning or error list for the bundle, and no failure taxonomy drawn from one. No source was edited to satisfy a compiler diagnostic.

## C. Structural verification

The Phase 17 independent check of the original artifact still stands (`valid: true`, 1,839,584 relocations, 461,402 instructions). This phase did not recompile the bundle, so there is no original-versus-recompiled comparison. Namespace identity, pattern programs, condition instructions, external types, and rule-reference identity were read from the original file only. Unexplained recompilation mismatches: not applicable. Structural equivalence of a reconstructed artifact is not claimed.

## D. Runtime validation

Blocked. The required environment is a signed, host-bound gVisor attestation for this 4.5.2 image. The record at `build/phase14/attestation/attestation.json` is schema `yaradec.sandbox-attestation/v2`, runtime `runsc` release-20261123.1, YARA 4.5.8 commit `84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`, host kernel `6.8.0-147-generic`. This Mac is Darwin arm64, `runsc` is not installed, and Docker's only runtime is `runc`.

Samples executed against Mailstrix: 0. Match observables: none. Disagreements: none observed. The result is blocked, not agreement.

The trusted fixture was compiled inside the 4.5.2 image. That image was not asked to scan anything with the Mailstrix rules.

## E. Performance

| Work | Time |
|---|---|
| Static audit (parse, decode, disassemble, bundle hashes) | 40.6 s |
| Image build, including upstream `make check` | 45.7 s |
| Trusted harness compile of 3 rules | under 1 s, including container start |
| Full pytest, with PostgreSQL | 191 passed, 6.61 s |

Peak RSS for a Mailstrix compile or scan was not measured. Those runs did not happen. No resource-limit event was raised by the static audit. The large-artifact profile and the Phase 17 scale measurements were not re-run and are not restated as a new throughput number.

## F. Research conclusion

| Level | Mailstrix |
|---|---|
| `RENDERED` | Yes. 16,093 / 16,093 rules, 89,288 strings, 2,445 files whose hashes match the manifest. |
| `COMPILE_VERIFIED` | No. Exact 4.5.2 exists and was not applied to this source. |
| `STRUCTURALLY_VERIFIED` | No. No recompiled artifact to compare. |
| `RUNTIME_VERIFIED` | No. Blocked. No attested 4.5.2 scanner on this host. |
| `RESTRICTED_PROOF_VERIFIED` | No new proof. |
| `FULL_ARTIFACT_ACCEPTED` | No. |

Compiler for the trusted fixture: YARA 4.5.2 commit `688268d83983a0d61bb68ef3d8dfd28102b7d1b4`. Runtime for Mailstrix: not executed.

## G. Remaining work

1. A host-bound gVisor attestation for image `sha256:b5d0493ef09a3e303a983ae187e12ea152c32448f2a2ce620304d5c51e09611d`, with this 4.5.2 `yarac` and `libyara.so.10`, is required before the bundle can be compiled or scanned.
2. The 62 namespace records with no rules have to be submitted as empty namespaces if the namespace table is compared. They are listed. They are not source files.
3. String externals are serialized as one shared empty string, and `VBA` as integer 0. Scan-time values remain a separate question and must be varied, not assumed.
4. The eight `OP_PUSH_RULE` bindings are unique only while each file keeps its manifest namespace. A flattened compile is the wrong experiment.
5. No compiler diagnostic against the recovered source exists yet. Training a successor model is not justified.

## Tests this phase

| Check | Result |
|---|---|
| pytest `tests`, `YARADEC_TEST_DSN` on `127.0.0.1:55432` | 191 passed, 1 deprecation warning, 6.61 s |
| ruff | clean on `src`, `tests`, and the Phase 19 Python audit |
| mypy | clean on 74 source files, after narrowing the resync assignment in `decoder.py` |
| YARA 4.5.2 `make check` | 17 passed |
| Namespace binding | passed on yara-python 4.5.4 and on the 4.5.2 harness |
| Mailstrix compile, structural diff, native scan | blocked |
| 4.5.8 image rebuild | not run |
| Release-audit script | not re-run; the Phase 18 implementation hash was recomputed and matched |
| Model training | not run |

Phase 19.1 continued from this blocked record. The bundle was compiled and
scanned under a new 4.5.2 attestation. The table in this file is the Phase 19
result. The later result is `docs/PHASE19_1_MAILSTRIX_EXECUTION.md`.
