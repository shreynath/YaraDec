# Compiled pattern recovery

## Exact-version evidence

The implementation targets YARA 4.5.8 commit `84b0e3cc…`. Pattern work was
based on the pinned `re.h`, `re.c`, `parser.c`, `scan.c`, `types.h`, and arena
buffers 3, 7, and 10. The recovery path does not receive original source.

`YR_AC_MATCH` records in `AC_STATE_MATCHES_POOL` are 40 bytes and reference a
`YR_STRING`, a forward RE program, an optional backward RE program, a next
  match, and a backtrack value. An atom can occur inside a pattern: the suffix is
verified forward and the prefix backward. Forward and backward programs are
first represented independently as typed graphs. Structured backward IR is
reversed only after compiler-shape reduction succeeds.

## Verified canonical subset

- Hex: literal bytes, `??`, high/low nibble masks, fixed and bounded gaps, and
  literal chains split at gaps above `YR_STRING_CHAINING_THRESHOLD` (200).
- Regex: literal bytes, dot, character classes, start/end anchors, word/space/
  digit classes and their negations, word boundaries, bounded dot repeats,
  nested alternation, concatenated branches, and canonical `*`, `+`, and `?`.
- Regex repetition: validated greedy/ungreedy bounded frames around literals,
  classes, concatenations, alternations, nested groups, adjacent regions, and
  backward verifier components.
- Optimized literal regex/hex records are re-emitted with their original pattern
  kind instead of being rewritten as text strings.

Every unsupported opcode, mask, graph, reverse program, or malformed reference
fails closed. The decompiler does not substitute a plausible pattern.

## XOR, base64, and ambiguity probe

The compiler-validated probe is
`research/fixtures/pattern_ambiguity.yar`. Reproduce it with:

```bash
docker run --rm --platform linux/arm64 -v "$PWD:/workspace" -w /workspace \
  yaradec-yara:4.5.8 yarac research/fixtures/pattern_ambiguity.yar \
  build/research/pattern_ambiguity.yarc
yaradec patterns build/research/pattern_ambiguity.yarc --json
```

The broader exact study is reproduced by
`scripts/compile_pattern_transformations.sh` and recorded in
`research/transformations/report.json`. Observed storage:

- XOR retains plaintext and a flag but no explicit range field. The implemented
  inverse walks the complete AC trie, aligns every atom using its backtrack,
  derives its XOR key, requires all pool records to be explained, and accepts
  only one contiguous key range. Full, single, narrow, overlapping, wide,
  short, and repeated-byte fixtures pass exact recompilation.
- `base64` and `base64wide` retain their flags but have zero-length, null
  plaintext payloads. The inverse experiment generator reproduces YARA's three
  alignment/trimming paths. It constructs exact collision witnesses where
  `"hello"` with the standard alphabet and `"HELLO"` with a custom alphabet
  compile to identical relevant structures for base64 and base64wide. These
  sources have the same matching semantics but prove source-level non-uniqueness;
  recovery remains fail-closed.
- A `[200-300]` hex gap becomes two string records linked through `chained_to`;
  the second stores the exact minimum/maximum gap. This restricted chain is
  recovered losslessly.

## Validation and reports

`yaradec patterns FILE --json` exposes per-pattern flags, canonical source,
decoded instructions, support status, and internal chain fragments. External
verification requires all of the following:

1. exact YARA 4.5.8 recompilation;
2. normalized condition-instruction identity;
3. typed condition-IR identity;
4. normalized canonical pattern-record identity; and
5. pattern graph equivalence under an explicitly limited byte-language model;
6. finite pattern/predicate-directed behavioral agreement; and
7. finite per-string occurrence, offset, length, and matched-data agreement.

The machine-readable pattern-family and pattern-opcode inventory is under
`pattern_metrics` in `build/external/evaluation/external-summary.json`.
Behavioral agreement remains finite evidence, not formal equivalence.
