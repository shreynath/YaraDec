# Pattern graph IR and equivalence model

## Scope and provenance

The graph layer targets the 26 pattern VM instructions declared by YARA 4.5.8
`re.h` at commit `84b0e3cc…`. Every node retains its RE-code offset, opcode,
operand bytes, direction, matching flags, and fragment index. Forward and
backward verifier programs remain separate graphs until a structured reduction
is proven safe.

`PatternGraph` records instruction boundaries, accepting `MATCH` nodes,
byte-consuming and epsilon edges, split/jump targets, repetition transitions,
and execution priority. Construction rejects duplicate offsets, invalid targets,
unreachable instructions, missing accepting states, and configured node/edge
limits. `PatternExpr` represents instructions, concatenation, alternation, and
repetition with offset provenance and greediness.

The compiler-shape reducer recognizes nested alternation,
concatenation with alternation, `*`, `+`, `?`, linear forward/backward
components, classes, assertions, negated/masked bytes, and bounded wildcard
gaps. It also validates and reduces nested or adjacent
`REPEAT_START_*`/`REPEAT_END_*` frames, retaining bounds, orientation,
greediness, body/continuation edges, nesting, and provenance. Crossing frames,
inconsistent operands, and resource-limit violations fail closed.

Canonical concatenation coalesces compiler-peeled copies surrounding a finite
repeat. This is required for idempotence: decompile, exact recompile, and
decompile again must produce the same Pattern IR even when atom selection moves
one or more copies into forward or backward verifier fragments.

## Equivalence statuses

For assertion-free Pattern IR, the verifier builds epsilon NFAs and compares
reachable product states over all 256 byte values. It returns:

- `proven_equivalent` under the stated byte-language model;
- `counterexample` with witness bytes;
- `inconclusive` when the product-state limit is exceeded; or
- `unsupported` for assertions or repetitions outside the bounded model.

Exact semantic Pattern IR identity after removing relocated instruction offsets
is a direct structural proof, including retained assertion instructions. For
nonidentical structures, the automaton fallback does not preserve anchors, word
context, modifiers, greedy match selection, match offsets/lengths, or fragment
chain observations. Those semantics require normalized exact recompilation and
direct match-observable validation. A graph result is therefore never reported
as proof of complete YARA scanning equivalence by itself.

Resource limits are 10,000 graph nodes, 30,000 edges, Pattern IR depth 128,
10,000 product-state pairs, and bounded-repeat expansion of 64.

## Reproduction

`yaradec patterns FILE --json` exposes graphs and Pattern IR. The external
finalizer records graph outcomes per string. The separate synthetic benchmark is
reproduced with:

```bash
./scripts/build_pattern_corpus.sh 150 5458
yaradec pattern-benchmark build/pattern-synthetic/seed-5458-count-150
```

The 15 topologies are assigned wholly to one split, and source is retained only
as ground truth. It is never supplied to reconstruction. No training is
authorized or performed.
