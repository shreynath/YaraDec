# Phase 6: structured pattern recovery and transformation inversion

## Scope and evidence model

This chapter describes deterministic recovery for YARA 4.5.8 commit
`84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`. The authoritative implementation
sources are `libyara/re.c`, `libyara/include/yara/re.h`, `libyara/atoms.c`,
`libyara/base64.c`, `libyara/ahocorasick.c`, and `libyara/scanner.c`. Recovery
receives only the version-21 compiled arena; original external source is never
an input.

The acceptance hierarchy is deliberately strict:

1. A decoder establishes exact instruction boundaries and references.
2. A compiler-shape reducer constructs typed Pattern IR or fails closed.
3. Exact YARA 4.5.8 recompiles the emitted candidate.
4. Normalized condition instructions, typed condition IR, and canonical pattern
   records must agree.
5. Pattern graphs must be structurally identical or pass the explicitly limited
   byte-language product check.
6. Directed rule decisions and full match observables are compared separately.

Only steps 3–5 admit a file to the verified count. Step 6 is finite empirical
evidence and is never described as formal equivalence.

## Pattern VM and decoder correction

RE_CODE contains concatenated, MATCH-terminated programs. AC match records can
point into a program at an atom-local verifier entry. The earlier decoder
searched arbitrary bytes before that entry; an operand byte could therefore be
mistaken for an opcode, creating a phantom split target or unreachable node.
Phase 6 walks only decoded program boundaries and selects the unique program
containing the reference. Two smallest exact-compiler triggers are retained in
`Pattern_Decoder_Regressions`.

The Pattern CFG records consuming and epsilon edges, priorities, direction,
flags, fragment identity, accepting nodes, and source offsets. Construction
rejects unknown opcodes, non-instruction targets, unreachable nodes, malformed
references, missing MATCH, and configured resource-limit violations.

## Structured repetition reduction

For every `REPEAT_START_GREEDY` or `REPEAT_START_UNGREEDY`, the reducer decodes
the lower bound, upper bound, and continuation displacement. It locates the
matching end instruction, then verifies all of the following:

- start/end opcode families and bounds agree;
- the end back-edge targets the first body instruction;
- the continuation is an instruction boundary within the current region;
- nested intervals are contained and never cross;
- bounds are ordered and `0xffff` is treated only as the compiler's unbounded
  sentinel;
- graph and IR depth/node/edge limits are respected.

The resulting `RepeatRegion` retains entry, body, end, continuation, bounds,
greediness, orientation, nesting depth, and provenance. Recursive region
reduction supports literal, class, concatenation, alternation, nested, adjacent,
greedy, ungreedy, and backward-oriented bodies.

Atom selection can peel exact copies from a repetition into forward or backward
verifiers. Canonical normalization compares semantic Pattern IR keys without
relocation offsets, absorbs matching prefix/suffix copies into finite bounds,
and merges compatible adjacent single-unit repetitions. This makes canonical
recovery idempotent across decompile/recompile/decompile. It does not merge
crossing frames or mixed-priority repetitions.

## Graph equivalence

Assertion-free Pattern IR is translated to a Thompson-style epsilon NFA and
checked through a bounded product traversal over all 256 byte values. The
method follows established finite-automata equivalence techniques; see Ken
Thompson, “Programming Techniques: Regular Expression Search Algorithm,”
*Communications of the ACM* 11(6), 1968, DOI `10.1145/363347.363387`, and
Hopcroft and Karp, “A Linear Algorithm for Testing Equivalence of Finite
Automata,” Cornell TR 71-114, 1971.

The proof model covers accepted byte sequences only. It does not by itself
prove anchors, word context, greediness, branch preference, scan modifiers,
occurrence selection, offsets, lengths, or chain behavior. Exact structural
identity and observable validation remain independent gates. Supported
inequivalence returns witness bytes; state-limit exhaustion is inconclusive.

## XOR inverse

YARA retains XOR plaintext but not its source range. Exact `atoms.c` shows that
the compiler emits selected atoms for every key in the inclusive range. The
inverse procedure therefore:

1. walks the complete reachable AC double-array trie;
2. collects every match-pool record referring to the string, including atom
   bytes, pool identity, and backtrack;
3. aligns each atom against retained ASCII and/or interleaved-wide plaintext;
4. derives a key only when every byte has the same XOR delta;
5. requires every observed pool record to be explained; and
6. accepts only one nonempty contiguous key set, rendering full, singleton, or
   explicit bounded syntax.

Traversal is bounded to one million states and eight atom bytes. Missing,
duplicated-but-unexplained, noncontiguous, or ambiguous evidence fails closed.
Exact fixtures cover full, singleton, narrow, overlapping, wide, short, and
repeated-byte cases.

## Base64 inverse and collision result

Exact `base64.c` prepends zero, one, or two `A` bytes, encodes with a 64-byte
alphabet, strips alignment-dependent leading/trailing characters, optionally
interleaves NUL bytes, and compiles the alternatives as a regex. The serialized
string record retains base64/base64wide flags but stores zero plaintext bytes
and no custom alphabet.

The bounded inverse experiment generator reproduces those sextet and trimming
operations. For a target and alternate plaintext it solves a one-to-one custom
alphabet mapping, fills unused alphabet positions deterministically, compiles
both sources with exact 4.5.8, and compares serialized strings, RE_CODE, the AC
transition and state-match tables, and the complete AC match pool.

Two concrete witnesses reproduce:

- `"hello" base64` with the standard alphabet;
- `"HELLO" base64("ABCDGlEFoHIJsKLvMZabWVNOPQRSTUXYchdefgijkmnpqrtuwxyz0123456789+/")`.

Their complete relevant structures are identical. The same holds for
base64wide. The pairs have identical matching semantics, so they demonstrate
source-level ambiguity, not semantic ambiguity. A decompiler could invent one
member of the class, but could not claim it was the original plaintext or
alphabet. Phase 6 therefore preserves explicit ambiguity and fails closed.

## Results, limitations, and threats to validity

The unchanged pinned corpus contains 1,250 exact-compiler-compatible files.
Phase 6 verifies 1,229 (98.32%), up 75 from the frozen Phase 5 baseline. All
31,922 hex, 1,139 regex, and 13 XOR instances recover; 42 base64 and six
base64wide instances remain unsupported. Exact gates establish canonical
compiled identity for the accepted subset, while 37,142 directed decisions and
37,142 full observable comparisons supply finite supporting evidence.

Threats include compiler specificity, atom-selection heuristics, bounded proof
resources, finite sample generation, repeated rules introduced by includes,
post-hoc source-label noise, and external-corpus representativeness. Greediness
and scan behavior are not implied by byte-language equivalence. The two pinned
corpora retain their upstream GPL-2.0 and Detection Rule License 1.1 terms and
are not redistributed by this project.

The remaining cases do not currently justify AI training. Base64 is a
many-source ambiguity without a unique label; empty arenas have no rule target;
and the single exact-recompile failure is a deterministic typed-call signature
problem. Training remains disabled.
