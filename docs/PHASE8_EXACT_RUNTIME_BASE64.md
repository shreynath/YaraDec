# Phase 8: exact runtime, canonical base64 inversion, and replication

## Scope and historical boundary

Phase 8 targets YARA 4.5.8 commit
`84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`. It does not rewrite the frozen
Phase 7 baseline under `build/external/baselines/phase7-1230/`. Phase 7's
37,174 behavioral records were produced with yara-python/libyara 4.5.4 and
remain labeled that way.

No Ollama inference, model download, training, or fine-tuning occurred.

## Runtime-engine audit

Before Phase 8, exact 4.5.8 performed fixture and recovered-source compilation,
while yara-python 4.5.4 loaded trusted compiled arenas, evaluated rules, and
extracted occurrences. Pattern-graph comparison was a deterministic static
model and invoked neither runtime. Phase 8 preserves these historical paths
and adds a separate exact backend.

| Responsibility | Historical engine | Phase 8 engine |
|---|---|---|
| Arena parsing and IR recovery | clean-room Python parser | unchanged |
| Authoritative compilation | YARA 4.5.8 container | unchanged |
| Rule decisions | yara-python 4.5.4 | native libyara 4.5.8 |
| Occurrence extraction | yara-python 4.5.4 | native libyara 4.5.8 |
| Restricted pattern equivalence | deterministic Python model | unchanged |

## Native exact-version oracle

`native/exact_scanner.c` uses the pinned public interfaces `yr_initialize`,
`yr_rules_load`, `yr_rules_scan_mem`, the scan callback, rule/string iterators,
and public callback structures. It is compiled and run inside
`yaradec-yara:4.5.8`; its JSON attests version 4.5.8, arena version 21, and the
pinned source commit. Fast mode is disabled. Both matching and nonmatching
decisions are requested.

The deterministic JSON records sample and rule hashes, flags, timeout,
externals, namespaces, public/private rule decisions, string identifiers,
anonymous/private state, duplicate occurrences, bases, offsets, lengths, raw
matched bytes in hexadecimal, XOR keys, warnings, and errors. Bytes are copied
from the live scan buffer while callback match records remain valid. Arrays are
sorted explicitly. Comparison mode retains full records only for disagreements
and emits canonical public-observable fingerprints for cross-runtime checking.

Private rules are absent from libyara's standard rule callback. The oracle
therefore records their decision at `SCAN_FINISHED` from the public scan context
before cleanup and labels whether the standard callback would report them.

The CLI interface is:

```bash
yaradec validate original.yarc recovered.yar \
  --trust-compiled --runtime exact-4.5.8 --json
```

Failure to build or run the exact backend is an error. It never falls back to
4.5.4 while reporting exact-version agreement.

The controlled native fixture covers text, hex, regex, overlapping and repeated
matches, `#`/`@`/`!`, greedy/ungreedy paths, word and file boundaries, ASCII,
wide, XOR, base64, base64wide, private and anonymous strings, two namespaces,
and `math.entropy`. A count mutation is detected. The report is under
`build/exact-runtime/oracle-fixture/`.

## Exact corpus revalidation

`scripts/run_phase8_exact_external.py` materializes the unchanged directed
sample strategy and executes one version-pinned container over the corpus. The
expanded final run produced:

| Metric | Exact 4.5.8 result |
|---|---:|
| Rule-containing file pairs loaded | 1,244/1,244 |
| Scan executions without error | 1,244/1,244 |
| Files with full native agreement | 1,244/1,244 |
| Directed samples | 37,610 |
| Complete native-record agreements | 37,610/37,610 |
| Scanner warnings / errors | 0 / 0 |
| Formal equivalence claimed | no |

The same original compiled artifacts were also scanned by yara-python 4.5.4.
Canonical public matching-rule and public occurrence fingerprints agreed on
37,610/37,610 samples. This result separates an actual runtime cross-check from
the 14 new files that simply lacked historical Phase 7 records. Artifacts are
`build/external/phase8-exact-runtime/exact-observable-summary.json` and
`python-native-summary.json`.

## Bounded base64 inverse

The solver in `evaluation/base64_inverse.py` models the exact 4.5.8 compiler
algorithm verified in `libyara/base64.c`. For each prefix alignment it maps
retained sextets to plaintext bit positions, enforces the compiler's leading
and trailing trimming, accounts for zero-interleaved wide source or output,
and applies an explicit 64-byte alphabet mapping. Duplicate alphabet bytes are
permitted because `grammar.y` validates alphabet length, not uniqueness.

Bounds cover plaintext length, symbolic bits, solver steps, wall time,
candidate count, alphabet candidates, and downstream compiler validations.
Timeout and resource exhaustion are not classified as unsatisfiable. Reports
use the required statuses and retain constraints, assumptions, limits,
alignment assignments, and candidates.

The canonical recovery path follows literal and jump verifier paths to `MATCH`,
reverses the backward portion, groups complete alignment triples, and solves
ASCII/wide source and base64/base64wide output hypotheses. A candidate is
rendered only if one standard-alphabet plaintext reproduces the complete
compiler-generated verifier-fragment multiset. It remains `SAT_UNVERIFIED`
until the external pipeline applies exact compilation, normalized condition and
pattern identity, graph gates, and exact-runtime observations.

All 48 transformed patterns in the 14 historical blockers met those gates:
42 base64 and six base64wide patterns, spanning 19 rules. All 14 files are new
verified canonical recoveries. None uses an occurrence-sensitive condition in
this corpus. The system claims zero verbatim source recoveries. Controlled
`hello`/`HELLO` custom-alphabet collisions still prove original-source
non-uniqueness. See `build/base64-inverse/phase8-base64-inventory.json`.

## Updated external result

| Metric | Phase 7 | Phase 8 |
|---|---:|---:|
| Compatible units | 1,250 | 1,250 |
| Rule-containing units | 1,244 | 1,244 |
| Validated empty artifacts | 6 | 6 |
| Accepted rule files | 1,230 | 1,244 |
| Accepted / compatible | 98.40% | 99.52% |
| Accepted / rule-containing | 98.87% | 100.00% |
| Recovered rule instances | 28,439/28,458 | 28,458/28,458 |
| Unique repository/rule pairs | 18,072/18,091 | 18,091/18,091 |
| Normalized structural identities | 1,230 | 1,244 |
| Restricted graph proofs | 19,666 | 19,674 |
| Runtime engine | yara-python 4.5.4 | native YARA 4.5.8 |
| Directed observable agreements | 37,174 | 37,610 |

The unchanged 1,250 denominator includes the six empty artifacts. Reporting
1,244/1,250 therefore does not describe six failed rules.

## Focused independent checker

`scripts/independent_arena_check.py` imports no decompiler code. It independently
checks the header, section contiguity, relocation sites and targets, summary
counts, condition instruction widths, jump boundaries, and terminal halt. It
accepted all 1,250 exact-compiled corpus artifacts. Five mutations affecting
magic, section layout, summary counts, opcode validity, and instruction
truncation were all rejected with zero incorrect acceptance.

Its scope is intentionally narrow. It does not independently recover typed IR,
normalize pattern graphs, or prove semantics. The machine report is
`build/independent-checker/phase8-audit.json`.

## Snapshot and clean-room replication

The workspace and its parent contain no applicable Git metadata; no commit is
invented. `scripts/create_phase8_snapshot.py` creates a deterministic archive,
normalizes metadata and gzip time, embeds every file hash, pins compiler and
external revisions, and excludes build products, external source, binaries,
secrets, caches, and model data. Repeated generation produced the same archive
hash. The manifest and archive are under `build/release/`.

The clean-room image derives from the already source-built exact 4.5.8 image,
installs `requirements-lock.txt`, runs the full available Python suite, Ruff,
Mypy, rebuilds the native oracle, and independently compiles/scans the focused
fixture. The executed run passed 73 tests with two Docker-dependent tests
skipped inside the container; the native fixture was run directly and passed.
External corpora are not redistributed and use the pinned retrieval workflow.
On the host, where Docker is available to those two tests, all 75 tests passed.
The exact upstream YARA suite separately passed 19/19 tests.

## Remaining limitations and ML assessment

The standard-alphabet canonicalization result is corpus-bounded. Arbitrary
unknown alphabets, incomplete/nonliteral verifier paths, longer inputs beyond
the configured bound, and source uniqueness remain unresolved. Finite native
agreement is not a whole-scanner proof.

The remaining potential learning tasks do not presently justify training. A
useful task would require independently labeled structured holes, a deterministic
baseline, exact compile/runtime validation, structure-disjoint splits, and a
demonstrable gain beyond program analysis. The local Ollama and MLX export code
is preserved, but training remains disabled.
