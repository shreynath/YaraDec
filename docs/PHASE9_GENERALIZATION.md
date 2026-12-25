# Phase 9: independent generalization and semantic assurance

## Scope and frozen baseline

Phase 9 evaluates whether the Phase 8 deterministic result generalizes beyond
the two repositories used throughout development. The frozen implementation is
the source archive `build/release/yaradec-phase8-source.tar.gz`:

- source-tree SHA-256:
  `d7ffb3d73db26affccd79413b9aec9b2815f39792f436c5ed6182d7f910667ca`;
- archive SHA-256:
  `0a4f66b8e04f51085864c87caef83af27c0b808b9e3d82898133a08004e0a379`;
- YARA commit:
  `84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`;
- standalone image: `yaradec-frozen:phase8`, built without mounting the active
  source tree.

The clean-room execution regenerated intentionally excluded compiled fixtures,
then passed 73 tests with two Docker-only skips, Ruff, Mypy, and the native
oracle. The machine record is
`build/phase9/frozen-phase8/verification.json`.

## Independent cohort

The cohort was collected on 2026-11-16. Recovery received compiled arenas and
placeholder paths only. Source was inspected only after the immutable
first-pass result was recorded.

| Repository | Pinned commit | License | Collected | Compatible |
|---|---|---|---:|---:|
| Trellix ATR | `1919562a59f190bda60c982424f6a24c542ee3e0` | Apache-2.0 | 125 | 125 |
| ditekSHen | `e76c93dcdedff04076380ffc60ea54e45b313635` | BSD-2-Clause | 8 | 8 |
| SEKOIA.IO Community | `ae52d3fed661f7459c3877fec630e66a1771d5d0` | Detection Rule License 1.1 | 756 | 755 |
| Volexity | `683296427d8c7f08938ce6c587f618c938cf4c54` | BSD-2-Clause | 27 | 26 |
| Google GCTI | `1c5fd42b1895098527fde00c2d9757edf6b303bb` | Apache-2.0 | 36 | 36 |
| ESET malware-ioc | `8921a81d245cce3f9b7a199b123d221ed8f1fe33` | BSD-2-Clause | 24 | 24 |

Two inputs were incompatible with the pinned compiler configuration: one
required an unavailable `vhash` identifier and one referenced `math` without
the import needed by YARA 4.5.8. The configuration and license inventory is
`configs/phase9_holdout_sources.json`.

Exact-source hashes found no duplicates against the 1,321 development files.
Exact compiled-binary and canonical-recovery hashes each found two ESET files
that duplicate development-corpus rules. No exact match is not proof of
independent authorship or absence of derivation.

## Frozen first-pass result

The locked first pass contains 976 collected files, 974 compiler-compatible
rule-containing artifacts, and no empty artifacts.

| Metric | Frozen Phase 8 result |
|---|---:|
| Complete compatible files | 972/974 (99.7947%) |
| Recovered rule instances | 2,852/2,854 (99.9299%) |
| Recovered unique repository/rule pairs | 2,851/2,853 (99.9299%) |
| Exact recompilations and normalized identities | 972/972 |
| Restricted graph proofs | 657 |
| Exact native observable agreement | 22,825/22,825 |
| Scan warnings, errors, or disagreements | 0 |

The descriptive file-level Wilson 95% interval is 99.2544% to 99.9437%.
Files within repositories are correlated, so this interval is not an estimate
over independently sampled rules from a universal YARA population.

The two failures were ESET hex strings containing unbounded chain gaps. The
compiled fragments used `INT32_MAX` as the upper bound. Phase 8 skipped those
fragments rather than inventing source. The immutable lock is
`build/phase9/holdout/FROZEN_PHASE8_FIRST_PASS_LOCK.json`.

## Post-adaptation result

After locking the first pass, the development implementation was extended to
decode literal verifier fragments in chained hex patterns and render `[N-]`
and `[-]` from the source-verified sentinel. A regression fixture now covers
the construct.

| Metric | Post-adaptation result |
|---|---:|
| Complete compatible files | 974/974 (100%) |
| Recovered rule instances | 2,854/2,854 |
| Recovered unique repository/rule pairs | 2,853/2,853 |
| Exact recompilations and normalized identities | 974/974 |
| Restricted graph proofs | 659 |
| Exact native observable agreement | 22,889/22,889 |
| Scan warnings, errors, or disagreements | 0 |

This is a post-adaptation result, not the unseen first-pass estimate. The exact
native YARA 4.5.8 result is primary. A supplementary yara-python 4.5.4 versus
native 4.5.8 comparison agreed on 22,789/22,889 observations; 100 differences
and two load failures demonstrate why a host-version cross-check must not
replace the pinned runtime.

## Condition VM investigation

The eleven Phase 8 decoded-only executable opcodes were inspected in pinned
`exec.c`, `exec.h`, and `grammar.y`.

- Newly reconstructed and exact-compiler tested: `OP_STR_TO_BOOL`,
  `OP_MATCHES`, `OP_OF_FOUND_IN`, and `OP_OF_FOUND_AT`.
- Interpreter-defined but with no emitter reference in the pinned compiler:
  `OP_SET_M`, `OP_SWAPUNDEF`, `OP_JUNDEF_P`, `OP_JFALSE_P`, `OP_JL_P`,
  `OP_JLE_P`, and `OP_JZ_P`.

The four-rule fixture passed normalized instruction, typed-IR, and pattern
identity plus 21/21 exact-runtime observations. No hand-authored bytecode was
invented for the seven compiler-unemitted operations. See
`build/phase9/opcode-investigation/opcode-investigation.json`.

An adversarial compiler-generated control-flow fixture combines nested range
iterations, backedges, boolean and stack merges, undefined propagation,
integer-to-float conversion, a module overload, a rule reference, and a
located quantified set. Its two rules passed every structural gate and 6/6
exact-runtime samples. See `build/phase9/control-flow/report.json`.

## Independent structural verification and shared assumptions

The standalone checker uses only the Python standard library and transcribed
YARA 4.5.8 layouts. It does not import the parser, disassembler, IR,
normalizer, pattern reducer, or renderer. It independently checks section
bounds, relocations, counts, instruction framing, jump boundaries, rule and
namespace identifiers, selected string fields, payload hashes, and condition
bytes.

| Gate | Reuses primary parser | Reuses primary IR/canonicalizer | Independent evidence |
|---|---:|---:|---|
| Primary normalized conditions | yes | yes | exact compiler plus standalone condition-byte hash |
| Primary typed IR | yes | yes | mutation counterexamples; no second semantic executor |
| Primary pattern records | yes | yes | selected raw records and payload hashes |
| Restricted graph proof | yes | yes | exact compiler and native occurrences; no second graph reducer |
| Native runtime | no | no | pinned `yr_rules_scan_mem` implementation |
| Standalone arena checker | no | no | structural only, not semantic execution |

For the frozen accepted pairs, condition bytes matched 972/972 and the selected
structure matched 970/972. Post-adaptation results were 974/974 and 972/974.
Both structural mismatches are explicit exact-count regex canonicalizations:
`{2}` became two repeated atoms, leaving behavior and normalized patterns
unchanged but removing the compiler's internal `STRING_FLAGS_GREEDY_REGEXP`
bit. The independent checker correctly prevented these from being described as
byte-identical. A targeted exact-repeat mutation passed all gates and 5/5
native observations. This is finite evidence for the specific equivalence, not
a claim that the greedy flag is generally irrelevant.

The checker rejected all five arena mutations. Its scope and exclusions are in
`build/phase9/independent-verifier/report.json`.

## Systematic mutation testing

Twenty exact-compiler cases cover comparisons, boolean logic, signedness,
float conversion, offsets, lengths, identifiers, quantifiers, regex bounds,
greediness, alternation priority, chain gaps, XOR, base64, imports, module
overloads, rule and namespace references, and a semantic-preserving exact
repeat rewrite.

- 16 intended semantic changes compiled; every one was detected by at least
  one structural or exact-runtime gate.
- Three intended invalid changes were rejected by exact YARA 4.5.8.
- One intended canonical equivalent survived every gate and agreed on all five
  directed exact-runtime samples.
- No expectation failed. One alternation-priority mutation preserved the three
  finite observables but was still detected by pattern-record identity.

A surviving mutant is a counterexample candidate, not automatic proof of a
validator defect. The report is `build/mutation-audit/mutation-audit.json`.

## Occurrence-sensitive oracle

The nonmalicious Phase 9 fixture covers overlaps, greedy/ungreedy lengths,
alternation priority, ASCII/wide/nocase interactions, word boundaries, chain
gaps, XOR boundaries, base64 fragments, and count/offset/length operators.
Original and recovered rules agreed on 12/12 full native records with fast mode
disabled, zero warnings, and zero scan errors. This remains a finite oracle,
not formal scanner equivalence. See
`build/phase9/observable-oracle/report.json`.

## Robustness and resources

Ten malformed arena mutations were processed only in bounded pure-Python
subprocesses, never by libyara. The primary parser and independent checker both
rejected 10/10, with no crash or timeout. Maximum primary-process resident set
size was 27,443,200 bytes.

Four exact-compiler stress artifacts exercised 1,000 rules, 500 strings, 128
source nesting levels, and 1,000 condition terms. All four compiled and
recovered. Maximum recovery resident set size was 31,277,056 bytes; measured
recovery wall times were 0.066 to 0.085 seconds on the recorded host. The first
1,000-term run exposed a recursive-renderer failure. The renderer now walks the
left-associated infix spine iteratively, and a 2,000-term unit test locks the
fix. These are bounded stress measurements, not asymptotic proofs. See
`build/phase9/robustness/report.json`.

## Prior-work comparison

The archived 2019 `jbgalet/yaradec` implementation at commit
`0467af99cb2c140d1c3099b74896a8d3b01012af` describes itself as a simple
decompiler. Its README states that regex is not extracted and conditions are
not reversed. It supports serialized format versions 11 and 12. An actual run
against the Phase 9 version-21 artifact exited with `Invalid file (unsupported
version)`, so a YARA 4.5.8 accuracy comparison would be technically unfair.

The `hillu/yara-rules-re` project provides bytecode inspection/disassembly from
the Reversing 2020 work, not complete source reconstruction or an equivalence
validator. These tools establish relevant prior art for inspection, but do not
offer a directly comparable YARA 4.5.8 full-rule benchmark.

The defensible contribution description is: **a practical compiler-guided YARA
4.5.8 decompiler with independently checked structure and exact-runtime
validation**. General CFG, symbolic-execution, Thompson-NFA, and automata
equivalence techniques are established methods; novelty claims should focus on
YARA-specific reconstruction, information-loss experiments, evidence layering,
and reproducibility.

## ML decision

No inference, model download, training, or fine-tuning was performed in Phase
9. The frozen baseline failed on two deterministic, source-verifiable chain
records and the post-adaptation system recovered both. There is no remaining
holdout failure with a structured input and independently verified target that
justifies model training for semantic decompilation. ML may be reconsidered for
source-style rendering, but it cannot recover information erased by the
compiler.

## Reproduction

From the repository root after installing the locked environment and building
the pinned image:

```bash
.venv/bin/python scripts/verify_frozen_phase8.py
.venv/bin/python scripts/run_phase9_independent_audit.py
bash scripts/run_mutation_audit.sh
.venv/bin/python scripts/run_phase9_observable_oracle.py
.venv/bin/python scripts/run_phase9_control_flow.py
.venv/bin/python scripts/run_phase9_robustness.py
.venv/bin/python scripts/run_phase9_prior_work.py
bash scripts/demo_phase9.sh
.venv/bin/python scripts/phase9_release_audit.py
.venv/bin/pytest -q
.venv/bin/ruff check src tests scripts
.venv/bin/mypy src
```

The workspace still has no project `.git` directory. A safe initialization
proposal is: review generated-artifact exclusions; run `git init`; commit only
source, tests, documentation, pinned manifests, and small machine-readable
reports; tag the verified Phase 9 source hash; and add a remote only after
explicit authorization. No repository or remote was created in this phase.

## Remaining limitations

- Results are exact for the pinned YARA 4.5.8 format, compiler, and evaluated
  environments, not arbitrary YARA releases or YARA-X.
- Seven executable interpreter opcodes have no pinned compiler emitter and
  remain decoded-only.
- The independent verifier is structurally independent but is not a second
  semantic executor or independent pattern canonicalizer.
- Runtime corpora are finite. Restricted graph proofs exclude important scan
  observables and do not constitute whole-engine equivalence.
- Namespace assignment has no single-file source syntax, and source spelling,
  comments, formatting, custom base64 provenance, and other erased choices are
  not generally recoverable.
- The holdout is larger and more diverse than the development corpus, but its
  files are repository-correlated and include two exact compiled duplicates.
