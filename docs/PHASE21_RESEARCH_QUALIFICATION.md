# Phase 21 — Independent generalization, replication and research qualification

Date: 2 December 2026. Workspace: `/Users/shreyaannath/Programming/YARA`.

**Decision:** the project is ready for technical review as a qualified deterministic recovery case study with a tested benign replication kit. Untouched production generalization and unaffiliated full-case replication remain unestablished. Hosted private beta remains **blocked**. No model was trained, no core decompiler was changed, and nothing was published or exposed.

Evidence paths below are relative to `build/phase21/` unless otherwise stated. The revised manuscript is `docs/PAPER_DRAFT.md`; its C01–C32 claims resolve in `claim-evidence-map.json`.

## A. Final Mailstrix case study

### Baseline preservation

The Phase20.1 report and evidence were audited before new evaluation. All 238 entries of its evidence manifest verified. The Phase21 baseline records 5,418 historical files from the Phase16–20.1 progression and prior phase reports, plus 291 implementation/configuration/test files. `baseline/implementation.tar.gz`, `baseline/manifest.json`, the previous manuscript, and SHA256SUMS were created before new artifact decompilation. Read-only modes and exclusive creation make a local tamper-evident freeze; this is not WORM storage. Volatile process/VM state and caches are explicitly excluded.

Baseline manifest SHA-256:
`687d61bdb845620b924c30add45584a2d77f2630a69102595140cee5a7c43e6e`.

The final preservation check finds all 5,418 historical files unchanged. Core source and existing tests are unchanged. The sole difference among frozen implementation files is a Ruff line-length comment added to the Phase21 freeze script itself after archiving; the archived script and baseline remain unchanged. New audit/package scripts are separate. See `baseline-verification.json` and `preservation-verification.json`.

Verified case identities:

- Original: `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700`, 53,811,513 bytes.
- Recompiled candidate: `0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e`, 54,095,960 bytes.
- Source-bundle manifest: `12e0d786ab86ec58e03fa013383443e437cc41980a765bf2ca8883f534e2f812`.
- Exact compiler: YARA 4.5.2, commit `688268d83983a0d61bb68ef3d8dfd28102b7d1b4`.

### Eight separate claims

1. **Canonical rendering:** 16,093/16,093 rules rendered after adaptation. This does not recover original source spelling.
2. **Exact-version recompilation:** all 16,093 rules compile under pinned 4.5.2, preserving 2,507 namespace submissions including 62 empty namespaces, with 89,288 strings.
3. **Complete structural classification:** every namespace/rule row has a final disposition; zero unresolved classifications under the current checker and proof overlay.
4. **Normalized structural identity:** 16,076 rows are exact under compared normalized properties. This is not identity of every serialized/global field.
5. **Restricted semantic evidence:** seven supported greedy-flag rows, nine restricted proofs, one classified literal compiler optimization. Five raw representation discrepancies remain. Proof assumptions exclude general resource, module, external and whole-scanner behavior.
6. **Finite runtime agreement:** 84 historical exact-4.5.2 samples agree after identity normalization, with no errors or warnings. Only three distinct rules are positive and fourteen have string hits. Raw arrays differ because string indexes differ.
7. **Whole-artifact semantic equivalence:** **INCONCLUSIVE**.
8. **Binary serialization identity:** **FALSE**.

Abstract-ready statement:

> On a development-exposed Mailstrix database, deterministic recovery rendered and recompiled all 16,093 rules with exact YARA 4.5.2. The final ledger contains 16,076 normalized exact matches, seven supported greedy-flag differences, nine restricted proofs and one compiler optimization, with zero unclassified rows. Eighty-four finite runtime samples agree; universal whole-artifact equivalence remains inconclusive and the serialized binaries differ.

The historical first pass failed the resource policy; later phases adapted parsing, pattern entry handling, rendering and compiler inputs. None of the final Mailstrix results is relabeled as untouched first-pass performance. Phase21 did not rebuild its candidate or rerun its untrusted native scans. It reverified the evidence, independently checked defaults, and freshly reran the five restricted-discrepancy proof bindings in `restricted-proof-replay/`.

## B. Independent generalization

### Acquisition and frozen first pass

`acquisition/inventory.json` retains the five historical public artifact records, earlier YaraVM fixture, and nine new inputs. Primary and exploratory denominators are separate. First-party metadata, repository trees, READMEs, license records, Git blob identities, acquisition URLs, local SHA-256 commitments and bytes are retained. Downloaded package/repository programs were not executed. No acquired compiled rules were loaded into native YARA.

The new cohort contains **nine distinct independently published files from two publishers**:

- **PackGenome:** eight published compiled `.yarc` files at revision `54d1a2352865735e7d6885bc8bf1a8a7d8c7fcae`. All eight match their Git blob SHA-1. All are arena version 19, and the frozen version-21 backend rejects them. The README names YARA 4.2.0, which is environment context rather than per-file compiler attestation. Repository BSD-3-Clause permission is recorded; third-party rule-collection attribution is not independently cleared, so nothing is redistributed.
- **Velociraptor:** one 6,048-byte regression fixture at revision `83387ea7f87d50bd3c4bafba6f672538bd34a132`, SHA-256 `bb760c772d2b41c0103b848b5594d0110479d310bc80738e49e9a5546eaec793`. Frozen static recovery renders its one rule and one string. The repository has an AGPL-3.0 license text. The artifact's exact compiler is not established by current dependency metadata; it remains exploratory.

Results: nine acquired; nine independently published; two publishers; one compatible static parse/render; eight unsupported formats; zero resource failures; **zero qualified untouched production holdouts**. Rule/string counts are known for the one compatible fixture only. Counts for the eight rejected arenas are null/unknown, not zero. Exact recompilation, structural correspondence following exact recompilation, and runtime agreement are not measured for the new cohort.

The frozen implementation archive was extracted before execution, and the first-pass worker imported that extracted source. `first-pass.json` and `first-pass-velociraptor.json` are read-only, retain commands/errors and baseline identity, and predate any later qualification analysis. There were no decompiler adaptations.

### YaraVM provenance check

The prior 7,501-byte five-rule fixture remains pinned to revision `3b4e357faf65097b0f7b444cc0199398c81e5253` and SHA-256 `a382bc16a818e2564581606cb8a5deb8ac12bead0b3eb86acc1763533e79ee45`. README, complete tree and loader/processor metadata establish its role as an IDA demonstration fixture. They do not establish an exact compiler version or explicit license grant. Arena version 21 does not supply either fact. The earlier five-rule rendering remains historical exploratory evidence, is not counted as a new Phase21 success, and is not promoted to a production holdout.

### Search scope and version boundary

The bounded search inspected first-party PackGenome, Velociraptor, YaraVM, Linux Malware Detect, CAPE and YARAForge metadata, plus retained APKiD package and YARAForge release inspections. CAPE/YARAForge pinned trees had no compiled-extension hits; LMD describes optional compiled caches without a matching committed compiled artifact. These searches are not proof that no other public compiled distribution exists.

APKiD's custom/legacy/DEX-modified formats remain explicitly unsupported. PackGenome v19 likewise needs a separately validated backend; no header rewriting or speculative loading was attempted.

## C. Scientific replication

### Deliverable and scope

`yaradec-phase21-replication.zip` contains the frozen deterministic source, exact compiler build recipes, dependency locks, benign sources and compiled fixtures, acquisition provenance, expected summaries, output schema, a hash-verifying entry point and documented full-workspace procedures. It contains no third-party compiled database or recovered rule source, model weights, private material or signing keys. A wheel is also retained. `package-check.json` records final hashes.

After extraction, the offline entry point is:

```sh
python3 reproduce.py --output /tmp/yaradec-static-replication
```

With the documented pinned compiler images available:

```sh
python3 reproduce.py --compiler-checks --output /tmp/yaradec-exact-replication
```

Each output directory must be new. Static mode records native checks as NOT_RUN. The exact mode is restricted to the bundled benign controls; it does not accept arbitrary external database paths.

### Results

Two ZIP builds are byte-identical; two wheel builds are byte-identical. A fresh temporary virtual environment installs the wheel without runtime dependencies. The installed CLI renders a bundled control to its expected hash. Both static and exact entry points pass from an extracted kit in that clean environment, and outputs satisfy the supplied schema.

Four fixtures cover two source controls compiled independently under 4.5.2 and 4.5.8. All sixteen rule instances render and recompile; all sixteen normalized rule comparisons are exact; sixteen paired finite CLI scans agree. This is limited control coverage. CLI string output does not replace the richer historical Mailstrix occurrence oracle.

The first packaging attempt failed because the active environment lacked setuptools for a no-isolation build. Its failure log is retained. The corrected build uses the pinned isolated build dependencies and passes. No source behavior changed to make the package pass.

### Reproduction limits

This is a clean-environment local replication, not unaffiliated replication. Full Mailstrix reproduction requires separately acquired artifacts, retained proof ledgers/sample corpus and a current authorized runsc attestation; the package does not claim to bundle those inputs. YARA source commits are pinned, but Ubuntu tags and apt versions are not content-pinned, so fresh container builds are not guaranteed byte-identical. The project's metadata declares MIT, but no top-level license notice was found; owner notice review remains necessary before public distribution. No publication was performed.

### Compiler-version checks

`upstream/version-source-audit.json` hashes relevant source files extracted from both existing pinned images. `arena.h`, `types.h`, `exec.h` and `re.h` are identical; opcode definitions match. The inspected module registry and `scan.c` also match. `re.c` and `exec.c` differ, including alignment-related changes and additional execution checks. The separate module-source hash inventory identifies nine changed C files across dex, dotnet, elf, macho and pe/authenticode components. Their runtime equivalence was not exhaustively tested. Shared arena headers are not a semantic-version equivalence proof.

## D. Verifier and local model audits

### Verifier independence

`verifier-import-audit.json` records imports and hashes. The normalized comparator shares the primary arena parser, record decoder, condition disassembler and pattern opcode definitions, but not the symbolic recovery or source renderer. Its correspondence and proof allowlists remain assumptions requiring evidence binding.

The standalone arena reader independently checks selected layouts, relocation bounds, instruction widths, branch boundaries, rule identities/flags, string fields/payloads and condition bytes. It does not independently verify every pattern or normalization. The Phase20.1 bounded pattern interpreter is separately implemented and bound to original/candidate bytes, but is not a general scanner semantics implementation or an externally certified proof system.

Fresh replay of the earlier independent corpus audit reproduces 972/974 accepted pairs in the historical first-pass/adapted runs, respectively, with 970/972 selected-structure identities and all 972/974 condition identities. The two flag-only exceptions remain visible. Five malformed-arena mutations are rejected. The separate 22 comparator/proof tests pass, covering changed operators, constants, branches, match lengths, flags, patterns, references and external types. These include structural controls that need not change rule truth; there is no universal semantic mutation-detection rate.

### New external-default counterexample

A benign rule `ext == 1` compiled with integer default 1 versus 0 receives `exact` from the frozen per-rule comparator, while native empty-input matching differs. `verifier-controls/replay/result.json` and `scripts/phase21_verifier_controls.py` reproduce it. The checker compares external name/type references but omits default values. Therefore exact per-rule structure cannot establish whole-artifact equivalence.

This is preserved as a qualification result; the frozen comparator is unchanged. A separate standard-library reader (`scripts/phase21_external_defaults.py`) dereferences Mailstrix's actual raw external values and confirms the original/candidate defaults agree: six empty strings and VBA=0. See `verifier-controls/mailstrix-defaults-independent.json`. The counterexample does not establish a Mailstrix mismatch, and does not erase its scoped structural classifications.

### Existing model, dataset and checkpoint

The selected Phase16 Qwen2.5-Coder 1.5B four-bit LoRA adapter and training artifacts remain preserved by hash. Base revision: `b3252a2f97102b1fb1571fec2c9b27219a8536be`; base weight SHA-256 `daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58`; adapter SHA-256 `8a23a2d066eeaa3f5e292f9a5f7508b6af0459030855c7fce3d574d26fbe244d`. The upstream model cards declare Apache-2.0.

Historical local training completed 400 iterations, rank eight over eight layers, 2.638 million trainable parameters, 120.86 seconds, approximately 2.779 GB peak MLX memory. It used 3,000 synthetic examples derived from 1,000 project-generated rules: 2,100 training, 450 validation, 450 test, with 14/3/3 structure families. Exact-hash and structure-label intersections are zero, but only twenty synthetic structures exist. Task D was not trained.

The best measured validation loss occurred at unsaved step 50; the selected saved checkpoint is step 100. Step100/400 test-output comparison exposed the final split. It cannot be treated as untouched for further selection.

A recount corrects the historical negative-repair description: 250 train and 50 validation negatives, **300/1,000 (30%)**, and **zero test negatives**. The historical “10%” description missed additional no-eligible-operator cases. No held-out abstention accuracy is supported.

### Output and compiler gates

The original `schema_valid` field means “parsed JSON object,” not schema conformance. An explicit post-hoc exact-key/type check happens to accept the same 148/150 historical adapter outputs; that separate recount does not change the old metric. Historical task results remain A 0/50, B 33/50, C 50/50 accepted. Base comparison originally used only thirty examples, so that overall comparison was unpaired.

Historical compiler gates use host yara-python 4.5.4 to compare condition CODE against 4.5.8-generated fixtures. Explanations are accepted for condition preservation, null attribution and string summary; factual completeness is not assessed. Task A supplies complete typed IR; task B still supplies typed IR with an artificial operator hole; task C includes the condition to copy. None is evidence of recovering missing real semantic information from raw binaries.

Fresh offline replay uses the same thirty exposed examples for both base and selected adapter. Base: 0/30 JSON objects or acceptances. Adapter: 29/30 objects and strict target shapes; A 0/10, B 6/10, C 10/10 accepted. A separate exact-4.5.8 recompile confirms A zero condition-identical candidates and B six. Four A and ten B candidates compile; syntax acceptance is distinct from condition identity.

Mean base/adapter generation time is 0.897/0.456 seconds. MLX peaks are 1.620/1.915 GB; process RSS peaks 1.151/1.186 GB. Both load successfully with offline settings and bounded 160-token output. These are local exposed-benchmark replays, not new independent model evaluation. `model/audit.json`, raw replay records, runtime versions and `model/exact-compiler-recheck.json` retain all denominators and outputs.

### Original AI objectives and successor decision

Implemented and demonstrated: local adapter training/loading, bounded structured output, controlled local operator repair, and narrow explanation-field preservation. Unsupported: successful complete-condition generalization, raw-binary semantic IR recovery, meaningful real failure repair, independently validated explanation quality, held-out abstention, and incremental complete Mailstrix recovery. The deterministic printer reproduces all fifty historical task-A targets; the adapter recovers none.

No successor training is justified. The new default-value omission is directly readable deterministically. The incompatible artifacts require version/backend work. There is no established real semantic hole with independent ground truth and a leakage-resistant cohort for a successor model. No new training or tuning was performed.

## E. Manuscript and scientific evidence map

`docs/PAPER_DRAFT.md` is rewritten around deterministic recovery and layered verification, with the model as an auxiliary experiment. Its previous state remains in the baseline. The paper covers architecture, provenance/exposure, historical and fresh results, version-specific limits, independent/shared verifier components, restricted proofs, runtime coverage, scale, security, model flaws and replication limits. It is marked unpublished.

`claim-evidence-map.json` maps C01–C32 to reports, hash-bound artifacts, commands, versions, methods, observed results and limits. Unsupported statements are explicitly rejected or revised: universal equivalence, binary identity, untouched production generalization, model-led complete recovery, fully independent semantic verification, historical schema-valid wording, held-out abstention, validation-only selection, and hosted-beta readiness. Citations use checked first-party repositories/model cards and publication records; no citation or peer-review status was invented.

## F. Regression and readiness

### Full pytest and PostgreSQL

Fresh disposable PostgreSQL 18.3 cluster, private Unix socket, UTF8 server/client, no TCP: all nine integration tests pass. Full pytest: **220 passed**, one existing deprecation warning, no skips/errors. The owned database cluster was stopped and removed. See `regression/`.

### Ruff and Mypy

Ruff passes for `src`, `tests`, all Phase21 scripts and the new reproduction entry point. Mypy passes for 75 source files. A broader sweep of every historical script still reports four pre-existing E402 import-order findings in `scripts/phase17_scale.py`; it is preserved, not silently repaired or described as clean. Initial eight line-length findings in the new freeze script were suppressed with a documented comment; frozen archive bytes were not changed.

### Upstream and structural checks

YARA 4.5.2: **17/17** upstream tests pass. YARA 4.5.8: **19/19** pass. Both have zero failures/skips/errors. Twenty-two comparator/proof tests pass, five malformed-arena controls reject, the independent historical audit replays, and all five discrepancy proof bindings rerun. The new external-default counterexample remains an explicit verifier limitation.

### Model loading and inference

Both untuned and selected models load and generate offline in the retained MLX environment. Thirty paired exposed examples per model are retained; nineteen saved adapter candidates also receive exact-4.5.8 compilation checks. This is a replay, not independent evaluation or training.

### Attestation and isolation

The existing VM was initially stopped. It was restored for the authorized checks and shut down afterward. Its new boot does not match the old trusted binding: verification fails with `SIGNING_KEY_HOST_UNTRUSTED`. No signing key was read and no trust record was widened. The earlier signature's future expiry does not make it valid for a changed boot.

Fresh benign runsc isolation: **11 PASS, 1 FAIL**. Scanner-crash containment has API health false both before and after; the local API was unavailable, so the required availability check cannot pass. Other resource/network/isolation controls pass. The legacy unsigned report is not a signed exact-4.5.2 attestation. No untrusted native scans ran under this failed gate. See `current-host-binding.json`, `attestation-verification.log`, and `isolation-report.json`.

### Clean install and reproducibility

The final package/wheel builds reproduce byte-for-byte within this environment. Clean installation, installed CLI, static reproduction, exact compiler controls, finite CLI comparisons and schema validation pass. Full external-case replay and fresh container-byte reproduction are not claimed.

### Independent readiness decisions

**Research:** qualified for technical review and local benign replication, with frozen evidence and explicit negative findings. Independent production generalization, fully independent semantic verification and unaffiliated full-case replication remain unestablished.

**Hosted private beta:** blocked. No new evidence of independent human participants, approved identities, operator authorization, hosted TLS/PKI or incident contact was supplied. Actual-host attestation also fails, and one current availability-dependent isolation gate is incomplete. Local tenant/retention/database tests and public artifact acquisition do not replace real-user pilot evidence. No loopback exposure, external message, public deployment or publication occurred. See `readiness.json`.

## G. Highest-value remaining gaps

1. Obtain an authorized, untouched compatible production distribution from another producer with exact compiler provenance, then freeze and run all denominators before adaptation.
2. Extend and independently review global-state verification, including external defaults, and strengthen independent pattern/normalization checks. Preserve the current counterexample as a regression target in any subsequent implementation phase.
3. Have an unaffiliated researcher execute the benign kit and then the permitted full case study under current signed isolation trust; finish project licensing notices and fully pin toolchain dependencies for public release.
4. Restore the required local API availability and obtain an authorized current host/boot-bound attestation before untrusted native work. Hosted beta additionally requires real participants, deployment/operator approval, identities, TLS and incident-response arrangements.

A successor model remains deferred until a real, independently measurable deterministic recovery limitation supplies a suitable benchmark.
