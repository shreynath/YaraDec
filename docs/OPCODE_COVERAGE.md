# Opcode and construct coverage

Opcode coverage and language-feature coverage are separate measurements.
Implementing one opcode does not imply support for every source construct that
uses it, and a common construct may compile to many opcodes.

The consolidated matrix at `build/research/coverage-matrix.json` records, for
each of 122 declared values:

- whether the decoder implements its operand width;
- symbolic status (`reconstructed`, compiler-pattern-only, control,
  decoded-only, or declared-unused);
- regression-test references;
- actual execution count in independently passing exact-version fixtures;
- actual occurrence count in the external corpora; and
- the precise unsupported limitation.

Current Phase 8 counts:

- 122 declared values; 118 executable decoder entries.
- 103 symbolically reconstructed or compiler-pattern opcodes, plus four rule
  and program-control opcodes.
- 56 opcodes actually executed by passing exact-version regression fixtures.
- 69 opcodes observed in external compatible binaries.
- 23/23 hand-authored fixture rules recovered. The exact native external run
  agreed on 37,610/37,610 directed observations.

The 11 executable entries that remain `decoded_only` are `OP_STR_TO_BOOL`,
`OP_SET_M`, `OP_SWAPUNDEF`, `OP_MATCHES`, `OP_JUNDEF_P`, `OP_JFALSE_P`,
`OP_JL_P`, `OP_JLE_P`, `OP_JZ_P`, `OP_OF_FOUND_IN`, and `OP_OF_FOUND_AT`.
The four declared-but-unused values are `OP_ERROR`, `OP_UNUSED`, `OP_JUNDEF`,
and `OP_JNUNDEF_P`. The machine report remains authoritative for status, test
references, limitations, and actual execution counts.

Phase 9 investigated all eleven against pinned `exec.c`, `exec.h`, and
`grammar.y`. Four are emitted by the exact compiler and are now reconstructed:
`OP_STR_TO_BOOL`, `OP_MATCHES`, `OP_OF_FOUND_IN`, and `OP_OF_FOUND_AT`. Their
four-rule fixture passes normalized instruction, typed-IR, and pattern identity
plus 21/21 native observations. The remaining seven—`OP_SET_M`,
`OP_SWAPUNDEF`, `OP_JUNDEF_P`, `OP_JFALSE_P`, `OP_JL_P`, `OP_JLE_P`, and
`OP_JZ_P`—have interpreter cases but no pinned compiler emitter reference.
They remain decoded-only rather than being assigned artificial source
semantics. The source-linked machine record is
`build/phase9/opcode-investigation/opcode-investigation.json`.

The condition-opcode matrix is distinct from the pattern VM. The external
summary's `pattern_metrics.decoded_instruction_counts` records actual decoded
RE-code instructions by name; the final run observed literals, any-byte,
nibble masks, classes, anchors, predefined classes/boundaries, bounded repeats,
split/jump graphs, and all four structured repetition-frame opcodes.

Construct coverage is separately enumerated in the same matrix. Nested
canonical loops, array/dictionary iteration, module function calls, indexed
object lookups, structured bounded/nested pattern repetition, backward pattern
graphs, XOR inversion, and bounded canonical base64/base64wide inversion are
verified subsets. General custom-alphabet base64 synthesis, noncanonical
popping branches, and arbitrary source patterns are not inferred from opcode
counts.
