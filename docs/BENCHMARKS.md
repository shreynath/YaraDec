# Benchmarks and verification

## 2026-11-21 Phase 9 independent generalization

- Frozen source verified independently of the active tree: source SHA-256
  `d7ffb3d73db26affccd79413b9aec9b2815f39792f436c5ed6182d7f910667ca`,
  archive SHA-256
  `0a4f66b8e04f51085864c87caef83af27c0b808b9e3d82898133a08004e0a379`.
- Six new pinned repositories: 976 files collected, 974 exact-compiler
  compatible, two environment/compiler incompatible.
- Frozen first pass: 972/974 complete files, 2,852/2,854 rule instances,
  2,851/2,853 unique repository/rule pairs, and 22,825/22,825 exact native
  observations. The two unresolved files contain unbounded hex-chain
  fragments.
- Post-adaptation: 974/974 complete files, 2,854/2,854 rule instances,
  2,853/2,853 unique pairs, and 22,889/22,889 exact native observations.
- Independent selected-structure checker: condition bytes identical for every
  accepted pair; selected structure identical for 970/972 frozen and 972/974
  post-adaptation pairs. The two repeated mismatches are internal greedy flags
  changed by exact-count regex canonicalization.
- Mutation audit: 20 cases, all 20 expected classifications met; 19 semantic or
  invalid changes rejected and one canonical equivalent accepted.
- Occurrence oracle: 12/12 full records; control-flow stress: 6/6 full records.
- Robustness: 10/10 malformed arenas rejected by both pure-Python checkers,
  zero crashes/timeouts; four of four bounded stress artifacts recovered with
  maximum measured recovery RSS of 31,277,056 bytes.

First-pass and post-adaptation scores are deliberately separate. Finite runtime
agreement and file-level confidence intervals are not formal equivalence or an
independent-rules population estimate.

## 2026-11-13 foundation run

- Host unit and round-trip suite: 27 passed.
- Ruff: clean.
- Mypy: clean for 23 source files.
- Exact upstream YARA 4.5.8 build in Ubuntu ARM64: 19 passed, 0 failed,
  0 skipped.
- Exact 4.5.8 onboarding recovery: 1/1 rule complete; 26/26 generated samples
  agreed.
- Exact 4.5.8 supported-subset recovery: 4/4 rules complete; 25/25 generated
  samples agreed.

These numbers establish build and regression health only. They are not a
reconstruction-accuracy benchmark.

The current behavioral tests cover small hand-authored rules and generated
literal/boundary samples. No claim of formal equivalence or real-world corpus
coverage is made. Future benchmark tables must record dataset provenance,
split policy, opcode coverage, complete-rule recovery, compilation success,
match agreement, disagreement direction, runtime, and model latency.

## 2026-11-13 local Ollama smoke experiments

Model: `llama3.2:3b`, structured JSON, temperature 0, loopback API.

- Onboarding rule: the proposal stayed unchanged, compiled, and produced
  byte-identical condition code. Prompt/evaluation counts were 508/44; reported
  total generation duration was 3.187 seconds.
- Four-rule subset: three proposals stayed unchanged. One proposal incorrectly
  replaced YARA's `#`, `@`, and `!` string operators with `$`. The combined
  candidate failed compilation and was rejected. Prompt/evaluation counts were
  1727/122; reported total generation duration was 2.664 seconds.

This tiny smoke test does not establish model quality. It demonstrates one
concrete deterministic failure mode and that mandatory validation prevents the
proposal from being accepted.

## 2026-11-13 exact synthetic corpus

Command: `./scripts/build_synthetic_corpus.sh 1000 458`

- Exact YARA 4.5.8 compiler-valid examples: 1,000/1,000.
- Complete deterministic recoveries: 1,000/1,000.
- Empirical behavioral agreements: 1,000/1,000.
- Unique source hashes: 1,000; unique compiled hashes: 1,000.
- Splits: 700 train, 150 validation, 150 test.
- Grammar structures: 20; structure overlap between splits: none.
- Executed opcode coverage: 43/118 decoded opcodes (36.44%).

These perfect rates apply only to the generated supported grammar. They do not
measure unsupported real-world constructs or prove equivalence.

## 2026-11-13 held-out A-D benchmark

Nine examples were selected round-robin from the three test-only structures:
string positions (`#`, `@`, `!`), integer-range loops, and loops nested in
boolean expressions. Model: `llama3.2:3b`, digest `a80c4f17…`, Q4_K_M,
temperature 0, schema-constrained output.

- A — deterministic: 9/9 compiled, code-identical, behaviorally agreed, and
  accepted; mean runtime 1.75 ms.
- B — decoded instructions + Ollama: 0/9 compiled or accepted. Failures included
  invented `$OP_INIT_RULE`, anonymous-string misuse, malformed comparisons, and
  two invalid structured responses.
- C — structured IR + Ollama: 0/9 compiled or accepted. Failures included
  invented `filedata`, dropped loop syntax, malformed comparisons, and corrupted
  string-position operators.
- D — deterministic condition + IR + constrained Ollama: 9/9 compiled,
  code-identical, behaviorally agreed, and accepted; mean runtime 599 ms.

D is not an improvement over A: the model preserved or copied an already-
correct deterministic condition while adding latency. For the currently
supported grammar, these results do not justify fine-tuning. Fine-tuning may
become worth testing only after a measured unsupported-IR task is defined.

## 2026-11-13 final expanded verification

- Python: 33 tests passed.
- Ruff: clean.
- Mypy: clean for 28 source files.
- Exact upstream YARA 4.5.8: 19 passed, 0 failed, 0 skipped.
- Exact hand-authored fixtures: 11/11 rules recovered; validation agreed on
  84/84 targeted samples (33 loop, 26 onboarding, 25 supported-subset).
- Hand-fixture execution observed 45/118 decoded opcodes (38.14%).

The machine has 24 GiB RAM. Ollama 0.40.16 exposes `llama3.2:3b` (2.0 GB) and
`qwen3:30b` (18 GB). The 30B model was not added to this benchmark: it is not a
small-model comparison and leaves little memory headroom on this host. No
smaller Qwen-family model is currently installed.

## 2026-11-14 full synthetic test split

All 150 held-out examples were evaluated deterministically: 150/150 compiled,
150/150 had identical condition code, and 150/150 agreed behaviorally. Results
were also 100% within each of the three held-out structures and difficulty
levels 3 and 4. Mean recovery/verification runtime was 0.50 ms. This remains a
supported-grammar regression result, not an external accuracy estimate.

Expanded exact fixtures now cover 17 rules and execute 56/118 decoded opcodes;
17/17 rules recovered and 129/129 targeted samples agreed.

## 2026-11-14 external evaluation

- 1,321 files collected; 1,250 exact-4.5.8 compatible.
- 595/1,250 files (47.60%) completely recovered and exact-recompiled.
- 595/595 had identical normalized per-rule instructions and typed IR.
- 589/595 raw code sections were identical; six import-placement differences
  were separated rather than mislabeled as condition failures.
- 18,156/18,156 predicate-directed benign samples agreed.
- Unique repository/identifier recovery: 6,506/18,091 (35.96%).

The 100-case unresolved benchmark contains only class-C information-loss
patterns. The typed-IR repair gate rejected all before inference; accepted and
harmful changes were both zero. No training occurred.

## 2026-11-14 compiled-pattern milestone

- Local suite: 45 tests passed; Ruff and Mypy clean.
- Exact upstream YARA 4.5.8 suite: 19/19 passed in the cached pinned build.
- Exact hand-authored fixtures: 19/19 rules recovered; 275/275 generated and
  pattern-directed samples agreed.
- External compatible files: deterministic complete recovery improved from
  595/1,250 (47.60%) to 1,025/1,250 (82.00%).
- Exact recompilation: 1,025/1,025 compiled; 1,025/1,025 preserved normalized
  condition instructions, typed condition IR, and canonical pattern records.
- External finite validation: 31,053/31,053 samples agreed across all 1,025
  verified files. This is not formal equivalence.
- Regenerated unresolved benchmark: one class A, 83 class B, and 16 class C;
  no model call was made because pattern-graph splice validation is absent.
- The pattern-directed corpus produced a counterexample to an early
  forward-only decoder. AC atom verification can include a reverse prefix
  program; joining that prefix fixed the issue, and non-linear backward
  programs now fail closed.

## 2026-11-14 structured pattern-graph milestone

- Local suite: 51 tests passed; Ruff clean; Mypy clean for 39 source files.
- Exact YARA 4.5.8: a fresh `make check` passed 19/19 upstream tests; all
  19 hand-authored fixture rules recovered and 325/325 directed samples agreed.
- Frozen comparison baseline: 1,025/1,250 (82.00%).
- New exact external result: 1,154/1,250 (92.32%), +129 files (+10.32
  percentage points).
- Exact recovered compilation: 1,154/1,154; normalized condition instructions,
  condition IR, and patterns: 1,154/1,154; raw code: 1,142/1,154.
- Graph equivalence: 12,153 proven under the limited byte-language model, zero
  counterexamples; 35,981 records not applicable.
- External rule decisions: 34,880/34,880. Match observables including string
  occurrences, offsets, lengths, and data: 34,880/34,880.
- Persisted wall runtimes on this host: external analysis 22.74 s, exact
  finalization/graph comparison 21.29 s, decision validation 11.65 s, and
  observable validation 11.59 s. These are single-run measurements, not a
  performance distribution.
- External pattern instances: hex 31,921/31,922 and regex 706/1,139 recovered.
- Coverage matrix: all 118 executable condition decoder entries are present;
  103 are symbolically supported, 56 executed in exact regression fixtures,
  and 69 were observed in the external corpus.
- Pattern synthetic set: 150/150 exact-compiler valid, 120 complete recoveries,
  30 intentional unresolved cases, 15 topology groups, 200 constructed graphs,
  110 Pattern IR roots, zero duplicate binaries, and zero structure leakage.
  All 1,770 directed samples for recovered structures agreed.
- Transformation study: 13 exact cases. Tested distinct XOR ranges and base64
  transformations remained distinguishable in complete relevant structures;
  exact inverse reconstruction remains unimplemented.

No Ollama inference was run because the remaining transformation and bounded-
graph holes do not yet have both a narrow output schema and a complete semantic
acceptance gate. Training remained disabled.

## 2026-11-15 high-coverage pattern milestone

- Local suite: 66 tests passed; Ruff clean; Mypy clean for 41 source files.
- Exact YARA 4.5.8: 19/19 upstream tests passed. All 21 exact fixture rules
  recovered; 415/415 fixture samples agreed.
- Frozen Phase 5 baseline: 1,154/1,250 verified files. Phase 6 preliminary
  recovery was 1,230/1,250; exact gates accepted 1,229/1,250 (98.32%), a net
  verified gain of 75 files.
- Exact gates: 1,229 candidates compiled; all 1,229 preserved normalized
  condition instructions, typed condition IR, and canonical pattern records.
  Raw code sections were identical for 1,214.
- Pattern graph comparison: 19,175 proven equivalent and 50,027 not applicable,
  with no accepted counterexample, inconclusive, or unsupported result.
- External pattern recovery: hex 31,922/31,922, regex 1,139/1,139, XOR 13/13,
  base64 0/42, and base64wide 0/6.
- Rule decisions and full match observables each agreed on 37,142/37,142
  directed samples across 1,229 files. This is finite evidence.
- Single-run host runtime/peak RSS: analysis 26.16 s/890,978,304 B; exact
  finalization 55.66 s/1,749,909,504 B; decision validation
  28.76 s/1,029,783,552 B; observable validation 28.84 s/1,031,421,952 B.
- The transformation study now contains 17 exact cases. Two generated
  base64/base64wide pairs are byte-identical in every relevant compiled section
  despite different plaintext/alphabet sources; XOR ranges are recovered from
  complete atom evidence.

No Ollama inference, model download, training, or fine-tuning occurred.

## 2026-11-15 Phase 7 exact acceptance

- Accepted external files: 1,230/1,250 (98.40%). All 1,230 candidates
  exact-compiled and passed normalized condition, typed IR, pattern-record, and
  restricted graph gates.
- Rule recovery remains 28,439/28,458. The accepted gain is
  `gen_webshells.yar`, fixed by signature-aware float reconstruction.
- Six byte-identical zero-rule arenas are validated `EmptyCompiledArtifact`
  inputs and do not enter the recovered-rule numerator. Fourteen base64-related
  files remain unresolved.
- Pattern coverage: hex 31,922/31,922, regex 1,139/1,139, XOR 13/13, base64
  0/42, and base64wide 0/6.
- Restricted graph results: 19,666 proven equivalent. Directed decisions and
  full observables each agreed on 37,174/37,174 samples across 1,230 files.
- Analysis: 29.02 s and 912,359,424-byte peak RSS. Finalization: 59.68 s and
  944,537,600-byte peak RSS, a 46.02% reduction from Phase 6's finalizer peak.
- The exact transformation study contains 25 cases. The base64/base64wide
  collision witnesses reproduce; no base64 source candidate was promoted.
- Mutation audit: 9/9 incorrect candidates rejected. Python: 69 tests passed;
  Ruff and Mypy clean. Exact upstream YARA: 19/19 tests passed.

Behavioral results are finite evidence, not formal equivalence. No model
inference, download, training, or fine-tuning occurred.

## Phase 8 exact runtime and canonical base64 recovery

- Exact native engine: libyara 4.5.8, commit `84b0e3cc…`, arena version 21,
  `yr_rules_scan_mem`, fast mode disabled.
- Canonical structural acceptance: 1,244/1,244 rule-containing candidates;
  1,244/1,250 against the unchanged compatible-unit denominator. Six units are
  validated zero-rule artifacts.
- Rule instances: 28,458/28,458; unique repository/identifier pairs:
  18,091/18,091.
- Pattern instances: hex 31,922/31,922; regex 1,139/1,139; XOR 13/13;
  base64 42/42; base64wide 6/6.
- Exact native observables: 37,610/37,610 across 1,244 files, with zero scanner
  warnings, errors, or disagreements.
- Runtime cross-check: yara-python 4.5.4 and native 4.5.8 public-observable
  fingerprints agreed on 37,610/37,610 samples.
- Base64 inverse: 48/48 bounded candidates passed exact compilation,
  normalized pattern/condition/IR gates, and exact-runtime validation. They
  are canonical equivalents, not verbatim or globally unique source claims.
- Restricted graph proofs: 19,674.
- Exact analysis/finalization single runs: 28.85 s / 915,947,520 B and
  60.56 s / 916,144,128 B peak RSS, respectively.
- Native batch scan: 28.04 s for 1,244 pairs and 37,610 samples. Preparation
  took 32.02 s; Python/native public cross-check took 3.29 s.
- Independent checker: 1,250/1,250 artifacts accepted; five of five mutations
  rejected; zero incorrect acceptance.
- Final host regression: 75/75 Python tests passed; Ruff and Mypy passed.
  Exact upstream YARA 4.5.8 passed 19/19 tests.

These are single-run measurements on this host. Finite agreement is not formal
equivalence.
