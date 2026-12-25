# Research log

## 2026-11-21 — Phase 9 independent generalization

- Verified the Phase 8 source/archive hashes and exact YARA commit, then built
  and executed the frozen source in a standalone image without mounting the
  active development tree.
- Collected and pinned six additional licensed repositories. Of 976 files, 974
  compile under the exact target. The locked frozen first pass recovered
  972/974 files and 2,852/2,854 rules with 22,825/22,825 native observations.
- Diagnosed two unseen unbounded hex-chain fragment cases only after locking the
  baseline. A source-verified fragment decoder raised the separate
  post-adaptation result to 974/974 and 22,889/22,889 observations.
- Implemented four compiler-emitted decoded-only condition operations. Seven
  interpreter cases have no compiler emitter and remain intentionally
  decoded-only.
- Expanded the standard-library arena checker to decode selected rules,
  namespaces, strings, payload hashes, and condition bytes. It exposed two
  internal greedy-flag mismatches from exact-count regex canonicalization.
- Expanded mutation testing to 20 exact-version cases, including namespace
  assignment and a semantic-preserving regex rewrite. All expectations passed.
- Added an occurrence-sensitive oracle, adversarial control-flow fixture, and
  bounded malformed/resource audit. The 1,000-term condition exposed a
  recursive printer limit; iterative infix rendering fixed it and a 2,000-term
  regression test preserves the result.
- Executed the archived 2019 YaraDec against a version-21 fixture; it rejected
  the unsupported format, so no unfair accuracy comparison is reported.
- No model inference, download, training, or fine-tuning was performed.

## 2026-11-13 — deterministic foundation

- Confirmed the upstream `v4.5.8` tag resolves to commit `84b0e3cc…`.
- Built the exact tag in an Ubuntu 24.04 ARM64 container with magic support.
- Ran the upstream suite: 19/19 tests passed.
- Confirmed both container CLIs report 4.5.8.
- Confirmed the host has Python 3.13.5, `yara-python`/libyara 4.5.4,
  Ollama 0.40.16, and local `llama3.2:3b` and `qwen3:30b` models.
- Host `yara` and `yarac` are not on `PATH`; exact-version compilation is kept
  isolated in Docker instead of installing system-wide packages.
- Ran the existing suite: 23 tests passed; Ruff and Mypy reported no issues.

Hypothesis retained: deterministic recovery should own exact compiler
semantics, while a local model should only propose improvements where a
measured deterministic gap exists.

## 2026-11-13 — exact-version integration and first model ablation

- Compiled two nonmalicious fixture files with exact YARA 4.5.8 in Docker.
- Recovered 5/5 rules across the fixtures. Empirical reports showed 26/26 and
  25/25 matching sample sets, respectively; formal equivalence was not claimed.
- The supported-subset fixture exercised literal modifiers, arithmetic,
  integer reads, string count/offset/length operators, short-circuit branches,
  and rule references.
- Added a loopback-only Ollama adapter with structured JSON responses,
  single-line source boundaries, compilation, and code-section identity checks.
- `llama3.2:3b` made no change to the onboarding condition; its candidate
  compiled to identical condition code.
- On the four-rule subset, the same model changed `#needle`, `@needle`, and
  `!needle` to invalid `$needle` comparisons. Compilation failed and the
  candidate was rejected. This is direct evidence that even a constrained
  local model can corrupt recovered semantics and cannot be trusted without
  deterministic validation.

## 2026-11-13 — loop recovery, corpus, and held-out benchmark

- Studied `OP_ITER_START_*`, `OP_ITER_NEXT`, `OP_ITER_CONDITION`, `OP_ITER_END`,
  memory counters, and popping branches in exact 4.5.8 `exec.c` and compiler
  grammar before implementation.
- Added verified recovery for integer ranges/enumerations, text enumerations,
  and YARA string sets. Six exact-version loop rules recovered and agreed on
  33/33 generated samples, including a loop nested in outer boolean logic.
- Generated a machine-readable inventory of all 122 declared opcode values:
  118 decoder entries plus four declared-unused macros.
- Built 1,000 seeded rules across 20 structures. Exact 4.5.8 compilation,
  deterministic recovery, and empirical validation succeeded for all 1,000.
- Exported 700/150/150 structure-disjoint MLX-LM chat records. Training remained
  disabled.
- On nine held-out examples, deterministic and hybrid systems passed 9/9;
  instruction-only and IR-only `llama3.2:3b` systems compiled 0/9. The hybrid
  system added latency without improving the deterministic result.
- Re-ran the expanded regression suite: 33 Python tests, Ruff, Mypy, 19
  upstream YARA tests, and all 11 exact-version fixture recoveries passed.
- Recorded but did not benchmark the installed 18 GB `qwen3:30b` model on the
  24 GiB host; it is outside the intended small-model comparison and has
  insufficient operational headroom for a responsible parallel baseline.
- Confirmed `train: false`, `training_authorized: false`, and no training or
  fine-tuning process was started.

## 2026-11-14 — independent corpus and typed-object milestone

- Pinned and compiled 1,321 files from two licensed public rule repositories;
  retained 71 exact-compiler failures and evaluated all 1,250 compatible files.
- Replaced the single-loop recognizer with recursive frame-aware recovery and
  verified nested/sequential loops plus PE array/dictionary iteration.
- Implemented typed module calls and array/dictionary index lookups after
  studying exact 4.5.8 grammar and VM stack behavior.
- Exact external recovery improved from 523 to 595 complete files. All 595
  exact-recompiled and matched normalized per-rule instructions and IR.
- Found and fixed anonymous-string set expansion: repeated `$` identifiers had
  caused 18 exact code mismatches. Mixed sets now collapse `$` once; all-
  anonymous sets emit `of them`.
- Ran 18,156 benign predicate-directed external comparisons with full
  agreement, without claiming formal equivalence.
- Built a 100-case unresolved benchmark. All remaining cases are pattern
  information loss, so the typed-IR repair gate made zero model calls.
- Ran all 150 held-out synthetic test examples deterministically with complete
  compilation, code identity, and tested-sample agreement.

## 2026-11-14 — compiled-pattern milestone

- Studied exact `re.h`, `re.c`, `parser.c`, `scan.c`, `types.h`, and the AC
  match pool layout before decoding pattern instructions.
- Added a typed pattern instruction decoder and canonical reconstruction for a
  restricted hex/regex subset, plus literal hex-chain recovery from serialized
  fragment links and gap bounds.
- Added `yaradec patterns`, controlled exact fixtures, pattern-directed sample
  generation, and normalized pattern identity to external verification.
- An initial forward-only implementation appeared to recover 1,099 files but
  failed 334/33,255 behavioral comparisons. The counterexample showed that AC
  atom selection had placed four required prefix bytes in a backward verifier.
  The implementation now reverses verified linear backward prefixes and rejects
  backward control flow. The final honest result is 1,025/1,250 files, with
  31,053/31,053 finite comparisons agreeing.
- Found and fixed an unrelated integer-to-double bug exposed by the expanded
  corpus: `OP_INT_TO_DBL` is a numeric conversion, not a bit reinterpretation.
- Probed xor/base64 storage with an exact-version research fixture. XOR keeps
  plaintext but no explicit range field; base64/base64wide keep no plaintext
  payload. These remain unsupported rather than guessed.
- Training remained disabled.

## 2026-11-14 — structured pattern-graph milestone

- Froze the reported 1,025/1,250 baseline and produced an all-blocker inventory
  for its 225 unresolved files.
- Added validated forward/backward Pattern CFGs, typed structured Pattern IR,
  compiler-shape reduction for nested alternation and canonical repetition, and
  bounded product-automaton equivalence with counterexamples.
- Extended validation to per-string identifiers, occurrence counts, offsets,
  matched lengths, and matched data.
- Exact external recovery reached 1,154/1,250. All 1,154 exact-recompiled and
  preserved normalized condition instructions, condition IR, and pattern
  records; 12,153 graph patterns were proven equivalent under the limited
  byte-language model with no counterexamples.
- Rule and match-observable differential runs each agreed on 34,880/34,880
  samples. This remains finite evidence.
- Built and exact-compiled a 150-example, 15-topology pattern corpus with
  structure-disjoint splits: 120 recovered and 30 remained unresolved.
- Compared 13 exact XOR/base64 transformation cases across complete serialized
  string, verifier, and AC structures. Tested semantically distinct cases were
  distinguishable, so they are classified as investigation/unproven inverse,
  not proven information loss.
- No model inference, download, training, or fine-tuning was performed.

## 2026-11-15 — high-coverage repetition and transformation milestone

- Froze the 1,154/1,250 Phase 5 reports, compiler/corpus revisions, and compiled
  fixture hashes before Phase 6 evaluation. The workspace is not a Git
  repository, so the manifest records `vcs_commit: null` rather than inventing
  a revision.
- Fixed two compiler-program discovery defects. Scanning arbitrary RE_CODE byte
  offsets had interpreted operand bytes as opcodes; walking only exact
  MATCH-terminated program boundaries removes phantom split targets and
  unreachable nodes. Minimal exact fixtures preserve both triggers.
- Studied exact 4.5.8 repeat-frame execution and implemented validated
  greedy/ungreedy bounded regions, nesting, adjacent regions, alternation
  bodies, backward orientation, and canonical repeat coalescing. The latter
  makes decompile/recompile/decompile idempotent across atom-split prefixes.
- Implemented a bounded AC double-array-trie decoder and XOR inverse. Every
  match-pool record must align with retained ASCII/wide plaintext and all
  derived keys must form one contiguous range; otherwise recovery fails closed.
- Reproduced the exact base64 compilation pipeline and generated two source
  collision witnesses. `"hello"` with the standard alphabet and `"HELLO"`
  with a custom alphabet compile to identical relevant structures for base64
  and base64wide. They are semantically equivalent but source-distinct.
- External exact verification reached 1,229/1,250 files, up 75 from Phase 5.
  All accepted files passed exact recompilation, normalized condition/IR/pattern
  identity, graph gates, 37,142 rule decisions, and 37,142 match-observable
  comparisons.
- Remaining: 14 base64 files, six zero-rule arenas, and one exact-recompile
  defect involving overloaded `math.deviation` calls. No model inference,
  download, training, or fine-tuning was performed.

## 2026-11-15 — Phase 7 exact calls and publication milestone

- Verified that `OP_CALL` preserves the compiler-selected argument format.
  Added source-verified math signatures and signature-aware float decoding.
  Both `math.deviation` overloads plus `entropy` and `mean` overloads pass exact
  fixtures.
- `gen_webshells.yar` now exact-compiles and passes every normalized gate.
  Accepted external recovery increased to 1,230/1,250.
- Reproduced all six zero-rule artifacts byte-for-byte from a controlled
  comment-only unit and added non-inflating `EmptyCompiledArtifact` handling.
- Added typed base64 ambiguity IR and bounded hypothesis search. Expanded the
  exact transformation study from 17 to 25 cases; collision witnesses reproduce
  and no source is guessed.
- Streamed finalization, externalized graph details, reduced AC-table expansion,
  and released decoded arenas earlier. Peak RSS fell from 1,749,909,504 to
  944,537,600 bytes.
- All 1,230 accepted files agreed on 37,174 decisions and full observables. A
  nine-case mutation audit rejected every incorrect candidate.
- Added clean-room checks and `PAPER_DRAFT.md`. No inference, model download,
  training, or fine-tuning was performed.

## 2026-11-16 — Phase 8 exact runtime and canonical inverse

- Implemented a native libyara 4.5.8 scan oracle with deterministic JSON for
  public/private decisions, duplicate string occurrences, offsets, lengths,
  matched bytes, bases, XOR keys, externals, warnings, and errors.
- Added `validate --runtime exact-4.5.8` with explicit failure and no version
  fallback. The controlled multi-namespace fixture and an incorrect count
  mutation independently exercise the oracle.
- Revalidated all 1,230 Phase 7 acceptances, then all 1,244 final
  rule-containing candidates. The final exact run agreed on 37,610/37,610
  samples with no warnings or errors. Public observable fingerprints also
  matched yara-python 4.5.4 on all samples.
- Implemented a bounded bit-constraint inverse for exact base64 trimming,
  ASCII/wide source, base64/base64wide output, and explicit alphabets. All 48
  transformed patterns in the 14 blockers produced one standard-alphabet
  canonical candidate and passed every exact structural/runtime gate.
- Final accepted recovery is 1,244/1,250 compatible units, or 1,244/1,244
  rule-containing units. All 28,458 rule instances and 18,091 unique
  repository/identifier pairs are recovered. Six empty artifacts remain
  separate.
- A clean-room independent checker accepted 1,250/1,250 artifacts and rejected
  five mutations. A deterministic source archive and containerized replication
  workflow were created and executed.
- No inference, model download, training, or fine-tuning was performed.
