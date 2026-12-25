# Implementation status

Verified on 2026-11-21:

- Complete foundation: packaging, diagnostics, bounded arena parser, structure
  extraction, table-driven disassembly, basic-block discovery, expression IR,
  deterministic printer, CLI, and unit/round-trip tests.
- Partial deterministic decompilation: common scalar, boolean, literal-string,
  integer-read, string-match, and quantified-set conditions.
- Pattern-complete for the tested canonical loop scaffold: integer range,
  integer enumeration, text enumeration, and string-set iteration; loops can
  be nested or sequential and participate in surrounding boolean expressions.
- Verified typed object subset: array/dictionary iteration, array/dictionary
  indexing, object fields, and compiler-preserved module function calls.
- Verified pattern subset: formal forward/backward CFGs, typed Pattern IR,
  hex literals/wildcards/masks/gaps/chains, regex classes/assertions, nested
  alternation, concatenated and backward branches, canonical `*`, `+`, and `?`
  graphs, and validated bounded/nested greedy or ungreedy repetition frames.
- Verified XOR subset: exact key range is inverted only when retained plaintext
  explains every observed AC atom/backtrack record and the keys form one
  contiguous range.
- Pattern verification: bounded byte-language product-automaton comparison,
  exact normalized pattern identity, and per-string occurrence/offset/length/
  data differential testing.
- Exact-runtime validation: a pinned native libyara 4.5.8 harness records all
  public/private rule decisions and complete string occurrences without fast
  mode. The CLI exposes it as `--runtime exact-4.5.8` without fallback.
- Canonical base64 subset: complete literal verifier paths are inverted using
  bounded bit constraints for explicit finite alphabets, source ASCII/wide,
  and base64/base64wide output modes. Candidates remain unverified until exact
  compilation, normalized structure, and exact-runtime gates pass.
- Experimental: local Ollama proposals for completely recovered conditions,
  with structured output, source boundaries, compilation, and condition-code
  identity checks. This is an ablation/readability experiment, not a repair
  path for unsupported constructs.
- Implemented research infrastructure: machine-readable opcode/rule coverage,
  seeded 20-structure generation, exact-compiler enrichment, structure-grouped
  splits, MLX-LM chat export, quality checks, and A-D held-out benchmarking.
- Not implemented: general symbolic custom-alphabet inversion,
  crossing/irreducible pattern graphs, arbitrary popping-branch merges,
  several uncommon coercion/aggregate opcodes, or training.

The authoritative executable status is `yaradec research-status`; this file
records dated research state and must be updated when milestones change.

Exact-version integration covers 23 hand-authored fixture rules. The generated
corpus contains 1,000 exact 4.5.8 examples, 1,000 complete recoveries, 1,000
empirical agreements, 1,000 unique sources/binaries, and no expression-
structure leakage across the 700/150/150 splits.

Independent external evaluation covers 1,321 files at pinned revisions. Of
1,250 exact-compiler-compatible files, all 1,244 rule-containing units now have
verified normalized condition-instruction, typed-IR, and pattern identity after
exact recompilation. The exact 4.5.8 native oracle agreed on 37,610/37,610
directed samples with zero scan errors or warnings. Six compatible inputs are
validated empty compiled artifacts and do not count as recovered rule files.
The historical Phase 7 result remains frozen at 1,230 files and 37,174
yara-python 4.5.4 comparisons.

Phase 9 freezes the Phase 8 implementation and adds an independent six-
repository cohort. Of 976 collected files, 974 compile with exact YARA 4.5.8.
The frozen first pass completely recovered 972/974 compatible files and
2,852/2,854 rule instances; its native oracle agreed on 22,825/22,825 complete
observations. After locking that result, unbounded hex-chain fragment recovery
raised the development result to 974/974 files, 2,854/2,854 rule instances, and
22,889/22,889 observations.

Four formerly decoded-only compiler-emitted opcodes are now reconstructed:
`OP_STR_TO_BOOL`, `OP_MATCHES`, `OP_OF_FOUND_IN`, and `OP_OF_FOUND_AT`. Seven
interpreter-defined operations with no pinned compiler emitter remain decoded-
only. A standalone selected-structure checker, 20-case mutation audit,
occurrence-sensitive native oracle, and bounded malformed/stress audit are
recorded under `build/phase9/` and `build/mutation-audit/`.
