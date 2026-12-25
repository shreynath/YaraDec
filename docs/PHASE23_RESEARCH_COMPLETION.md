# Phase 23 — Artifact semantics, historical recovery, and local model qualification

Research record, completed 4 December 2026. Unpublished. Machine-readable evidence is under `build/phase23/`. The manuscript and claim map distinguish historical observations, new controlled experiments, and post-adaptation results. No model weights, historical corpus artifacts, Mailstrix source, or Mailstrix candidate were replaced.

## Baseline and scope

All 686 Phase22 manifest entries and all 39 claim bindings were checked before implementation changes. The source-only baseline contains 390 implementation/configuration/documentation files. Its manifest SHA-256 is `10d077a8d04d7b01599c4bb73d999130789a145c547764621dfcce19a1be5fbc`; its source archive is `8afdbfc5dad4d91046fc1b82931f85f5d398fc9c65346a24993d1ebcc635b17e`. The prior manuscript is retained verbatim in `baseline/paper-before-phase23.md`. Historical source bindings affected by current code changes resolve through the source snapshot/archive rather than pretending that the working source is unchanged.

The work uses the existing local environment and project VM. No public deployment, third-party outreach, cloud inference, paid resources, or successor training occurred.

## A. Mailstrix import semantics

### Actual serialized difference

Fresh extraction records every OP_IMPORT offset, eight-byte serialized operand, referenced module name, instruction position, preceding completed rule and following rule identity. `imports/compilation-order.json` records namespace tables, serialized rule groups and the reconstructed source manifest order. Each arena has 2,445 nonempty namespace groups. The original producer's precise sequence of compiler API calls is not recoverable merely from these associations.

The original has 379 imports; the candidate has 17,115, exactly seven imports in each of 2,445 source files. Original multiplicities are pe 312, math 22, hash 19, dotnet 17, elf 5, console 3 and string 1. Both first-occurrence sequences are dotnet, pe, hash, math, console, elf, string. The original first loads occur before rule indices 4, 30, 36, 67 and 4,965; the candidate loads all seven before its first rule. All three console-using rules occur after all seven original first loads. OP_IMPORT has a global module operand, not a namespace operand.

### Exact-source lifecycle and observable scope

Pinned 4.5.2 commit `688268d83983a0d61bb68ef3d8dfd28102b7d1b4` supplies the audited source. Process initialization traverses the compiled module table independently of import instructions. During a scan, `yr_modules_load` first looks in the global object table. An existing module returns success before allocation, declarations, callbacks or module loading. A first load creates an object, emits IMPORT_MODULE, installs declarations and the object, runs module loading, then emits MODULE_IMPORTED. A failure propagates through OP_IMPORT and stops condition execution. Rule callbacks follow successful condition execution; teardown traverses the fixed module table, not reversed import order.

Math installs constants; console and string have empty load routines; hash creates a per-scan cache; PE, ELF and dotnet interpret scan memory through their own module objects. This trace does not establish universal purity of every transitive parser, callback, allocation, timeout or environment effect. Callback failures and observable console placement prevent an unconditional import-order normalization.

### Controlled experiments and disposition

A separate callback-observation image passed all twelve isolation probes and received its own signed attestation. Thirty-six paired observations, comprising 72 containers, compare reversed order, duplicate imports and moved first loads. Four benign samples include empty/text data, a synthetic PE header and a benign ELF used only as scan data. All seven actual modules are exercised. No positive .NET sample is supplied, and module outputs beyond the recorded PE field and condition outcomes are not exhaustively observed.

Under passive callbacks, all twelve pairs agree on rule records and scan errors. Reversing order changes callback traces; moving the PE import across a console call changes the trace. A callback that rejects PE after more than three unique imports causes all four reversed-order pairs to differ in scan success and resulting rule callbacks. Deliberate ELF failures occur on both sides but at different trace positions. Duplicate-import pairs have identical traces in all twelve runs, including both failure modes. The complete observations are retained in `imports/runtime-results.json`; assertions are replayed by `scripts/phase23_import_analysis.py`.

The repeated-import component is **PROVEN_NONOBSERVABLE_WITHIN_MODEL**: after a successful first load, a stable object table and nonmutating callbacks make each later import an immediate successful return. Removing those returns preserves subsequent module state, callbacks, rule decisions and string observations by induction. Instruction count, elapsed time, timeout boundaries and first-load resource failures are outside that projection.

The overall Mailstrix disposition is **FINITE_TEST_AGREEMENT_ONLY**. First-load hoisting remains unproven for complete artifact semantics. The controls establish possible observability, not an actual Mailstrix matching counterexample. Phase23 does not repeat the historical Mailstrix native corpus. The earlier 84 normalized finite observations remain historical evidence. No source-order correction is justified by the new controls; the source bundle and compiled candidate remain unchanged. Whole-artifact acceptance stays **INCONCLUSIVE**, and the existing five raw representation discrepancies and import/environment restrictions remain explicit.

## B. Historical YARA

### The 4.2.0 failure is explained, not erased

The unchanged compiler is commit `136794355c51242b595af42309a234846d534e8b`, built on aarch64 with GCC 13.3.0 and `--prefix=/opt/yara420 --enable-magic`. Exact structure sizes, configuration, kernel and linked libraries are recorded in `legacy/layout-toolchain-final.txt`.

The original 14/15 failure repeats on container overlay storage, even with SYS_PTRACE added. The failing assertion is `test_process_scan` at `tests/test-rules.c:3111`: scanning a child mapping should yield one matching rule but yields zero, despite scan return code zero. `native/legacy_process_repro.c` reduces this to the unchanged upstream mapper helper and a parent scanning only its own child. An unfaulted file mapping on a device whose major number is zero is missed; the patched/resident mapping is found. On a normal disk-backed volume, both are found.

The source explains the interaction: 4.2.0 treats a mapping as file-backed only when the device major is nonzero; otherwise it creates an anonymous buffer and copies only pages indicated as present by pagemap. A nonresident file mapping can therefore be skipped on overlay storage. This is a filesystem-dependent historical process-scanning limitation, not proof of an ARM64, optimization, endian or dependency problem. The library was not patched. The full, unskipped upstream suite passes **15/15 twice** on disk-backed storage, including a run without additional process-reading capability. The original failure and the permission-control failure remain recorded. Phase23 validation uses memory scans, which do not enter this process-scanning path.

### Dedicated backend and verified layout

`yaradec.legacy.v19` is explicitly selected through `yaradec legacy-recover INPUT --output-dir NEW_DIRECTORY`. The modern parser still rejects v19. The backend does not patch version bytes or mix 48-byte rule offsets into the modern rule parser. Shared readers are limited to source-checked identical record layouts; the rule decoder and opcode table are separate.

The source and an independent compiled sizeof/offsetof oracle establish: six-byte header, twelve-byte section entries, eight-byte references; 48-byte rules; 56-byte strings; 16-byte namespaces; 24-byte externals; 32-byte metadata; and 40-byte AC matches. Rule identifier/tags/metadata/strings/namespace references are at offsets 8/16/24/32/40. `required_strings` is absent and represented internally by a documented unavailable sentinel, never fabricated as evidence. Condition numbers differ from the modern table; pattern negation opcodes 0xAE/0xAF are absent and rejected.

Stage A checks version, canonical section bounds, truncation and limits. Stage B checks relocation sites, required pointer relocations, duplicate relocations, records, sentinels, ownership, rule initialization/termination and final HALT. Stage C recovers supported condition IR and pattern programs. Stage D emits separate namespace files and preserves typed external defaults, raw scalar bytes and defined status in the manifest. Stage E remains separate: rendering never implies compiler or semantic acceptance. Limits are 64 MiB, two million relocations, four million instructions and expression depth 128. Legacy loops, zero quantifiers, unknown formats/opcodes and unsupported external types fail closed. In particular, historical `0 of` must not silently become modern `none of`.

Ten controlled categories cover Boolean/numeric conditions, literals, regex, hex, quantifiers, rule references, modules, typed externals and multiple namespaces. All ten render and compile with exact 4.2.0. Nine pairs are byte-identical. The regex pair differs only in the greedy flag after expanding a fixed repetition; its result remains separately labeled rather than normalized to exactness. Two additional controls verify rejection of legacy loops and zero quantifiers. Mutation tests exercise malformed bounds, relocations, rule structure, opcode versions and newer RE instructions.

The dedicated 4.2.0 runtime passed twelve isolation probes, received an independent signature, and passed current trust checks before each native job. Fifty paired benign memory scans agree with zero scan errors or warnings. The historical match structure has no XOR-key field; the scanner reports that field as null, not an invented zero. Runtime coverage is finite, and does not validate the known process-scanning limitation.

### Eight PackGenome artifacts: post-adaptation only

The eight original frozen first-pass version failures remain unchanged. The first adaptation attempt hit a recursion limit on the large database; that attempt is preserved. A bounded iterative check now rejects excessively deep expressions per rule. A final recheck confirms unchanged generated bundles for the recorded final results.

All eight decode structurally: **11,247 rules and 33,747 strings**. The backend produces condition IR for 10,513 rules and source for **10,511**, with 736 unsupported rule outcomes. Pattern recovery flags all 33,747 string records as supported, which is a candidate-recovery count rather than a claim that the incomplete artifacts are verified.

Per-artifact results, keyed by the beginning of each frozen SHA-256:

- `5737bef192`: 10,250 rules, 13,407 strings; 9,586 conditions and 9,584 rendered rules. Partial recompilation fails on references to unsupported omitted rules. No native comparison is run for that failed candidate.
- `d5a2173c26`: 228 rules, 1,528 strings; complete recovery, byte-identical 4.2.0 recompilation, three agreeing paired scans.
- `c84e89f7e4`: 5 rules, 46 strings; complete, byte-identical, three agreeing paired scans.
- `38e8042441`: 79 rules, 1,644 strings; 9 conditions and 9 rendered rules. The partial candidate compiles but differs structurally and in all three complete-record comparisons. It is rejected as an artifact reconstruction; these results are not presented as a matching counterexample for retained rules alone.
- `c92f340469`: 15 rules, 82 strings; complete, byte-identical, three agreeing paired scans.
- `ed701942b5`: 230 rules, 8,865 strings; complete, byte-identical, three agreeing paired scans.
- `2979553596`: 17 rules, 180 strings; complete, byte-identical, three agreeing paired scans.
- `4ea6a6373b`: 423 rules, 7,995 strings; complete, byte-identical, three agreeing paired scans.

Thus **six of eight** post-adaptation artifacts, containing 918 rule instances, have independently checked full compiled-byte identity. The native checks used the attested 4.2.0 image. The publisher's README association with 4.2.0 is contextual evidence; its actual per-artifact compiler remains unestablished. There is one publisher, not eight independent producers. No claim of untouched first-pass production generalization is added.

## C. Local AI

The base revision, adapter, tokenizer, dataset and historical outputs are preserved. Base weights remain `daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58`; adapter weights remain `8a23a2d066eeaa3f5e292f9a5f7508b6af0459030855c7fce3d574d26fbe244d`.

### Diagnosis and decoder

Eighteen ablations use only exposed validation examples. Increasing output allowance from 256 to 1,024 tokens does not fix adapter repetition on the two Phase22-format controls. The base continues to wrap those outputs in Markdown. One older training-format validation example succeeds for the adapter with the chat template at both limits; removing the template does not fix the tested failures. All 2,100 training records fit the configured 512-token training length; the longest has 283 tokens. Tokenizer round trips pass. Training targets use action/value or action/reason, while Phase22 requires action/node. These observations support format sensitivity and repetition; they do not isolate overfitting or model capacity as a causal explanation.

The installed MLX-LM 0.32.2 generation path supports logits processors. `reconstruction/constrained.py` uses an actual token trie and masks every forbidden next token to negative infinity before selection. The seven possible complete outputs are six operator proposals and explicit abstention. Symbols and constants stay in immutable input; the model never generates replacements for them. Invalid constraints, duplicate tokenizations, incomplete paths, prompt/cache mismatch and invalid schema paths fail closed. The decoder accommodates MLX's one-step EOS look-ahead by allowing only EOS in that terminal state. Six actual adversarial generations remain inside the language; a dominant forbidden logit is also masked. This is token-constrained generation, not fence removal or postprocessing.

### Untouched evaluation and separate metrics

Fourteen validation and 36 final cases are frozen before inference. The final set has 24 negatives and 12 positives. Exact prompt and complete problem-payload overlap checks pass within/between splits and against prior training/Phase22 prompts. Family templates are shared across splits; this is not task-family independence. Compiled witnesses cover missing operands/symbols, contradictory observations, unsupported opcodes, lost original spelling, ambiguous external types, requested semantic changes and ambiguous operators. Distinct spelling witnesses compile identically. Targets and alternative source witnesses are excluded from model prompts.

On the 36 final cases:

- Base raw: 36 parseable and schema-valid outputs, 24 compiler-accepted proposals, 15 compiled-byte equal proposals, **3** semantic-gated compiler-verified repairs; **0/24** correct abstentions and 24 unsupported guesses.
- Base constrained: 36 legal token paths and schema-valid outputs; the same semantic counts as raw base, including 3 repairs and zero correct abstentions.
- Adapter raw: 36 parseable JSON outputs but only **9** satisfy the closed schema; 3 compiler-accepted proposals, 2 compiled-byte equal proposals, **0** accepted repairs, **1/24** strict correct abstentions and 2 strict false abstentions.
- Adapter constrained: **36** legal/schema-valid outputs, 3 compiler-accepted and 2 compiled-byte equal proposals, **0** accepted repairs, **18/24** correct abstentions, **12/12** false abstentions, and 6 unsupported guesses.
- Deterministic: **12/12** compiler-verified repairs and **24/24** correct abstentions.

No incorrect repair passes the combined semantic/compiler gate. No method adds a recovery beyond deterministic analysis. Compiler acceptance and even equality with one hidden completion do not prove uniqueness on an ambiguous case. Type correctness, symbol/constant binding, compiler acceptance, structural identity, abstention and incremental recovery remain separate fields in `model/evaluation.json`.

The raw adapter expresses 18 correct and 12 false abstention *intents* if disallowed extra fields are ignored. This post-hoc diagnostic is not raw schema compliance. It shows that constraints primarily repair the output contract here; they do not demonstrate improved semantic reasoning. Further training is **not justified** by a measured unresolved reconstruction opportunity. The model remains an untrusted proposal source, not a reliable semantic assistant.

## D. Scientific generalization

Development-exposed Mailstrix, frozen external cohorts, post-adaptation PackGenome, exploratory Velociraptor/YaraVM, internal compiler controls, synthetic model training and untouched model evaluation remain separate evidence categories. Internal fixture counts are not production holdouts.

A selective search checked exact-version compiled-rule queries and first-party Elastic/YARAForge release inventories. Elastic's queried release list is empty. The latest checked YARAForge core archive matches its published SHA-256 and contains a text `.yar` source file, not a YARA arena. Implementation hashes were frozen before archive inspection. No newly qualified compiled production holdout was obtained; this bounded search does not establish absence of other public distributions. See `generalization/search.json` and `forge-archive-inventory.json`, with first-party URLs and hashes. No downloaded software was executed.

## E. Security and verification

Read-only final trust verification accepts four immutable images: retained 4.5.2 and 4.5.8 runtimes, the new 4.5.2 module probe, and the new 4.2.0 runtime. Each has twelve successful isolation observations. Wrong boot, runtime, image and expiry cases are rejected; the older historical binding remains rejected. The key expiry stays 4 December 2026 at 22:02:11.906317 UTC. No signature authorizes another boot or execution after expiry. The private key stays on the VM. Network isolation, nonroot execution, read-only input/root, dropped capabilities, memory/CPU/process/output/time limits and forced cleanup remain enforced.

Required engineering checks passed: **321 pytest tests**, including all nine PostgreSQL integration tests; no skipped tests; Ruff clean; mypy clean across 83 source files. The one warning is an existing Starlette/httpx deprecation. Exact upstream suites pass 17/17 (4.5.2), 19/19 (4.5.8), and 15/15 (4.2.0 on disk-backed storage). Fourteen independent modern comparator mutations are detected or rejected. Legacy mutations, typed external-default tests, import-runtime assertions, strict proposal tests and abstention tests are included in the recorded checks. Historical negative logs remain present.

## F. Research deliverables and replication

`docs/PAPER_DRAFT.md` is updated without changing historical metric values. `build/phase23/claim-evidence-map.json` binds current claims to artifact hashes, compiler/runtime identities, procedures, assumptions, counterexamples and unresolved scope. `summary.json` and `evidence-manifest.json` provide the completion matrix and local evidence inventory.

The unpublished benign replication ZIP includes the current implementation, controlled modern/legacy/import fixtures, external-default and mutation controls, exact toolchain records, model protocol/outputs/decoder diagnostics, public attestations and the research map. It excludes third-party rule corpora, recovered PackGenome/Mailstrix source, model weights and private keys. Its internal map is the pre-package evidence map; the final external map adds the package digest without creating a circular hash dependency. `package-check.json` records deterministic archive/wheel builds and clean installation/execution. Saved native observations and signatures are replayable evidence, not fresh authorization on the reproducer's machine. Fresh native execution needs that host's own accepted attestation.

The unresolved outcomes are research results: Mailstrix first-load hoisting is not universally proven nonobservable; two legacy artifacts remain incomplete; producer compiler provenance and untouched production generalization remain absent; constrained generation does not establish model semantic reliability. No threshold was lowered to remove these limitations.

## G. Separate readiness assessments

### 1. Deterministic reconstruction

Ready for scoped research use on the tested modern formats; the large Mailstrix recovery remains development-exposed. Experimental legacy recovery is explicitly selected and bounded.

### 2. Artifact-level verifier integrity

Improved and fail-closed: rule bodies, globals, imports, runtime settings, exact bytes and finite observations are separate claims. Universal artifact equivalence remains unclaimed.

### 3. Exact-version runtime validation

Validated for the recorded 4.5.2, 4.5.8 and 4.2.0 images on the recorded boot until expiry. The 4.2.0 process-scan limitation and unknown publisher producer build remain restrictions.

### 4. Legacy format support

Partial, experimental support for the pinned v19 subset. Six published artifacts reproduce exactly after adaptation; two are rejected as complete reconstructions. No universal v19/v4.2-family compatibility claim.

### 5. Independent generalization

Unestablished for an untouched qualified operational production holdout. Six post-adaptation successes from one research publisher are reported separately.

### 6. Local model reliability

Not ready for semantic reconstruction. Constrained syntax is verified within seven outputs; semantic repair and abstention remain inadequate. No incremental recovery or new training.

### 7. Scientific publication

The manuscript, negative results and inspectable replication package support technical review. Unaffiliated replication, broader positive runtime coverage, qualified untouched generalization and owner/license review remain outstanding. Nothing is submitted or published.

### 8. Hosted private beta

Not approved by this work. Host-specific isolation evidence does not establish deployment readiness, queue-level recovery, operational support or multi-user qualification. Existing infrastructure remains private.
