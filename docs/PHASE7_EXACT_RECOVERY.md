# Phase 7: exact module calls, ambiguity preservation, and acceptance hardening

## Scope and frozen baseline

Phase 7 preserves the Phase 6 artifacts under
`build/external/baselines/phase7-1229/`. The frozen accepted result is
1,229/1,250 compiler-compatible files. Recovery continues to consume compiled
arenas only; original source is read after recovery for labels and evaluation.

The Phase 7 target remains YARA 4.5.8 commit
`84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`. No model inference, download,
training, or fine-tuning was performed.

## Signature-aware module calls

Study of `grammar.y`, `exec.c`, `modules.h`, and `modules/math/math.c` established
that `OP_CALL` points to the compiler-selected argument-format string. The
compiled operand therefore distinguishes `math.deviation("iif")` from
`math.deviation("sf")`. The implementation now records the function path,
selected argument format and types, result type, known overload candidates,
compiler-inserted conversions, and operand provenance.

The external failure was not ambiguous overload resolution. A literal `89.0`
was stored by `OP_PUSH` as its IEEE-754 bit representation, but the old call
recovery rendered that raw value as an integer. Signature-aware argument
decoding now reinterprets only arguments whose selected format requires a
float. Exact fixtures cover both `deviation` overloads and the data/string
overloads of `entropy` and `mean`.

`gen_webshells.yar` now emits `89.0`, compiles under exact 4.5.8, and passes all
structural gates. No cast or constant was guessed.

## Explicit acceptance lifecycle

External records now distinguish these stages:

1. typed IR recovered;
2. source generated;
3. exact source compilation;
4. compiled-structure validation;
5. finite rule-decision validation;
6. finite full-observable validation; and
7. accepted complete recovery.

Preliminary source generation does not count as accepted recovery. Diagnostic
bytecode origins and operand-provenance offsets remain available in IR output,
but are omitted from relocation-independent semantic normalization.

## Empty compiled artifacts

The six zero-rule source files are entirely commented or otherwise contain no
active declarations. Their compiled artifacts are byte-identical, with SHA-256
`7a1cc6e69d0a74639351e32e3fcf3b91776e4cbad4d4e7ac0c7082a91f2db723`.
Each contains one `default` namespace, zero rules, zero strings, no imports or
externals, and only `OP_HALT`.

A controlled comment-only unit compiled with exact 4.5.8 reproduces that hash.
`EmptyCompiledArtifact` therefore classifies these inputs explicitly. They are
valid compatible compilation units but do not count as recovered rule files or
inflate the 1,250-file recovery rate. The reproducible record is
`build/empty-artifact/report.json`.

Controlled import-only and external-definition variants are distinguishable:
the former retains `OP_IMPORT` and the module name, while the latter retains a
typed external record. Neither variant is byte-identical to the six corpus
artifacts.

## Base64 ambiguity IR and bounded inverse search

Every base64/base64wide string now has typed ambiguity IR containing:

- transformation mode and serialized zero-length plaintext state;
- explicit unknown plaintext and alphabet fields;
- alignment hypotheses without invented assignments;
- every match-pool verifier reference and decoded forward/backward program;
- observed AC atoms, backtracks, and provenance; and
- the fail-closed acceptance policy.

The bounded inverse routine evaluates only an explicit finite set of plaintext
and alphabet hypotheses. It reproduces the known `hello`/standard-alphabet and
`HELLO`/custom-alphabet collision for base64 and base64wide. These pairs have
identical relevant compiled structures, proving source non-uniqueness, not
different matching semantics. No base64 source is emitted or accepted.

The exact transformation study now contains 25 cases covering lengths one,
two, three, four, and longer values; repeated bytes; an embedded NUL; plaintext
wide encoding; base64wide; default, rotated, reversed, and collision alphabets;
and multiple overlapping patterns. The two base64 collision pairs and one XOR
spelling pair remain the only complete relevant-structure collisions observed.

## Memory optimization

The finalizer now streams JSONL records, writes graph details incrementally,
traverses AC tables without expanding each 32-bit entry to a Python integer,
omits diagnostic graph serialization during acceptance, and releases the first
decoded arena after retaining compact normalized snapshots.

On the same 1,250-compatible-file corpus:

| Measurement | Phase 6 | Phase 7 | Change |
|---|---:|---:|---:|
| Finalizer peak RSS | 1,749,909,504 B | 944,537,600 B | -46.02% |
| Finalizer runtime | 55.66 s | 59.68 s | +7.23% |
| Analysis peak RSS | 890,978,304 B | 912,359,424 B | +2.40% |
| Analysis runtime | 26.16 s | 29.02 s | +10.93% |

The analysis increase reflects retained base64 ambiguity evidence. Verification
coverage was not reduced. The largest remaining peak is the normalized state
for an aggregated 7,614-rule file.

## Independent mutation audit

Nine exact-compiler mutations were tested. All nine were rejected, with zero
incorrect acceptance. The cases change a comparison operator, numeric type,
match offset, repetition bound, greediness, XOR range, base64 fragment, string
declaration, or module overload. Exact compilation rejects invalid candidates;
condition, IR, pattern-record, graph-counterexample, and observable gates reject
the valid-but-wrong candidates.

The structural inputs are compiled by YARA 4.5.8. The additional runtime
observable cross-check uses the installed yara-python 4.5.4 and is labeled as
such; it is corroborative rather than an exact-version acceptance claim. See
`build/mutation-audit/mutation-audit.json`.

## Phase 7 results

- Compiler-compatible units: 1,250/1,321 collected; 71 remain source-incompatible.
- Units containing rules: 1,244; validated empty artifacts: 6.
- Accepted complete recoveries: 1,230/1,250 (98.40%), or 1,230/1,244
  rule-containing units (98.87%).
- Rule instances recovered: 28,439/28,458; unique repository/identifier pairs:
  18,072/18,091.
- Exact candidate compilation and all normalized gates: 1,230/1,230.
- Pattern recovery: hex 31,922/31,922; regex 1,139/1,139; XOR 13/13;
  base64 0/42; base64wide 0/6.
- Restricted pattern-language equivalence: 19,666 proofs, with no reported
  counterexample among accepted candidates.
- Directed rule decisions: 37,174/37,174 agreed.
- Full match observables: 37,174/37,174 agreed; zero disagreements.
- Python tests: 69 passed; Ruff and Mypy clean.
- Exact upstream YARA suite: 19/19 tests passed.

The +1 accepted file relative to Phase 6 is `gen_webshells.yar`. The remaining
14 compatible unresolved files all contain base64/base64wide transformations.
The six empty artifacts are neither unresolved rules nor recovered rule files.

Finite tests are evidence, not proof of complete scan equivalence. Graph proofs
cover restricted accepted byte languages and do not independently prove scan
priority, context, or all match observables.
