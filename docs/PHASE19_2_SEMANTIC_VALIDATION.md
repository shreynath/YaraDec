# Phase 19.2 — Structural parity and semantic differential validation

This phase starts from the frozen Phase 19.1 artifacts and asks which of the
remaining differences change YARA 4.5.2 matching. `stage-d.yarc` was not
overwritten. The new candidate is `build/phase19_2/recompiled.yarc`.
Machine-readable counts are in `build/phase19_2/summary.json` and
`build/phase19_2/structure.json`.

## Baseline

The original arena is still SHA-256
`f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700`,
53,811,513 bytes. `build/phase19/recompiled/stage-d.yarc` is still SHA-256
`4f480bddba04fdf57c2e6d82ec75f894d9e3101ecc8df4ed03bf8a48af2ddb5e`,
54,091,971 bytes. The VM boot id is still
`4e3a9002-b393-459f-9480-3e92f66f58e3`, so the Phase 19.1 attestation remains
the one that covers image
`sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270`.
It expires `2026-12-04T22:02:11.906317+00:00`. Native scans in this phase used
that image and `runsc`. No model was trained.

## Structural analysis

Rule bodies are the instructions from `OP_INIT_RULE` through that rule's
`OP_MATCH_RULE`. Jumps are compared as distances from the rule's first
instruction. Rule references are compared as namespace and identifier.

| Check | Result |
|---|---|
| Rules by namespace and identifier | 16,093 and 16,093 |
| Rule flags, privacy, tags | equal |
| Metadata | equal |
| Literal payloads | equal |
| String identifiers and source modifiers | equal |
| External names, types, and value slots | equal, including integer `VBA = 0` and the shared empty string slot |
| Module names | the same seven: `pe`, `math`, `hash`, `dotnet`, `elf`, `console`, `string` |
| `OP_IMPORT` counts | 379 in the original, 17,115 in `stage-d` |

`17,115 = 2,445 × 7`. The renderer emits every import in every namespace file.
The original emits an import only for a namespace that uses that module.
`yr_modules_load` runs once per `OP_IMPORT`. The module set is the same.
Repeated loads are a source-representation difference, not a new module.

### OP_HALT

YARA 4.5.2 `_yr_compiler_compile_rules` writes one `OP_HALT` at the end of the
code section. Both arenas have exactly one, and it is the last byte
(original offset 2,479,605 in 2,479,606 bytes; `stage-d` offset 2,630,229 in
2,630,230 bytes). The only jump that targets it is the final rule's
`OP_INIT_RULE` skip. It is not inside any rule body. The two Phase 19.1
discrepancies were the trailer being grouped onto whichever rule the linear
disassembler treated as last. A yara-python fixture that compiles `Alpha` and
`Beta` in both orders produces the same rule-body opcode sequences and one
trailing halt. That regression is `tests/test_phase19_2.py`.

### The eleven condition-body differences

After the halt is left outside the rule, 16,082 rule bodies match, including
local jump distances and rule-reference targets. Eleven bodies differ at the
first `OP_PUSH` whose relocation points into the string table. The opcode
stream and jump distances match up to that relocation. Those eleven rules are
the rules whose string records carry the flag differences below. The
difference is the string-record header, not a different condition operator.

### GREEDY_REGEXP

`stage-d` has 16 strings with `GREEDY_REGEXP` set on the original and clear
on the candidate. Their verifier opcode-name sequences match. YARA 4.5.2
`parser.c` sets the flag when the regex AST contains a greedy quantifier.
`scan.c` passes it to `yr_re_exec` as `RE_FLAGS_GREEDY` and also uses it as
`replace_if_exists` when two matches share an offset. `re.c` at this tag does
not read `RE_FLAGS_GREEDY`. The remaining effect is which length is kept when
the same offset is reported twice.

The recovered source for these strings does not contain a greedy quantifier
that the 4.5.2 parser would flag, and the verifier programs already match.
No directed sample in this phase produced a different match length for them.
They stay a potential semantic disagreement. Quantifiers were not inserted
to force the flag on.

On the new artifact the counts are 1,230 original strings with the flag and
1,214 recompiled strings. The gap is still 16.

### DOT_ALL

`scan.c` does this before `yr_re_exec`:

```c
if (STRING_IS_DOT_ALL(ac_match->string))
  flags |= RE_FLAGS_DOT_ALL;
```

`re.c` then lets `.` match a newline only when that flag is set. The two
original-only `DOT_ALL` bits were a real matching difference, not a label.

The current renderer appends `s`. Regenerating the bundle changed two
namespace files and two bytes (23,220,268 to 23,220,270). Manifest SHA-256
`12e0d786ab86ec58e03fa013383443e437cc41980a765bf2ca8883f534e2f812`.
The new artifact has 12,422 `DOT_ALL` strings on each side.

A witness built from the corrected `$re1` expression distinguishes the flag
under exact 4.5.2 in the attested sandbox:

| Sample | Original | `stage-d` | New candidate |
|---|---|---|---|
| No embedded newline | match, length 61 | same | same |
| Newlines in the `.{0,N}` gaps | match, length 383 | no match | match, length 383 |
| First byte flipped | no match | same | same |
| Empty file | no `$re1` match | same | same |

`stage-d` disagrees with the original on the newline sample for
`sigbase-apt_unc3886_virtualpita.yar` /
`M_Hunting_Python_Backdoor_CommandParser_1` and the yaraforge copy of that
rule. The new candidate agrees on all five samples, including that
counterexample. The same split is locked for `/a.b/s` versus `/a.b/` in
`tests/test_phase19_2.py`. The unit test uses yara-python 4.5.4. The table
above is YARA 4.5.2.

## Empty namespaces

`yr_compiler_add_file` creates the namespace before parsing. An empty file, a
comment-only file, and an import-only file each compiled with result 0 and
left a namespace record with no rules. The fixture is
`build/phase19_2/empty-namespace.yarc`. The 62 Mailstrix names were submitted
as empty files, not as dummy rules. The new artifact has 2,507 namespace
names, and the name set equals the original. The serialized table is still
not byte-identical.

## Compiler warnings

The new compile submitted 2,507 files, saved 16,093 rules, and returned 0
from every `yr_compiler_add_file`. Wall time was 7,011 ms. OOMKilled was
false. Limits were 6 GiB, 4 CPUs, 512 pids, network none, read-only root,
`runsc`. The output is 54,095,960 bytes, SHA-256
`0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e`.

The 12 warnings are the same messages as Phase 19.1. Eleven are
`string "…" may slow down scanning`, which `parser.c` emits when atom quality
is below the compiler threshold. One is the unbounded-dot warning from
`yr_re_ast_has_unbounded_quantifier_for_dot` on `Contains_VBE_File`. Both are
performance warnings from the 4.5.2 compiler. They were not edited away.

## Runtime coverage

The five witnesses were scanned against the full original ruleset and each
candidate, with the serialized externals. After the dot-all fix, semantic
comparison (string index removed, identifiers kept) found 0 disagreements.

| Sample | Rule decisions | Rules with any string hit | Occurrences |
|---|---:|---:|---:|
| Ordinary `$re1` witness | 3 | 29 | 41 |
| Newline witness | 3 | 36 | 60 |
| Long witness without newlines | 3 | 27 | 154 |
| Flipped first byte | 1 | 29 | 39 |
| Empty | 1 | 0 | 0 |

The designed positive rules are the two command-parser rules. The other
string hits are overlaps with those bytes, not a constructed corpus for those
rules. `ESET_Not_Ms_PRIVATE` matches every sample, including the empty file.
Phase 19.1's three samples and two external assignments remain a separate
finite agreement. This is not behavioral validation of all 16,093 rules.

## Acceptance

| Claim | Result |
|---|---|
| Source rendered | Yes. New bundle, 16,093 rules, 2 files changed for `DOT_ALL`. |
| Exact compiled | Yes. 2,507 files, 16,093 rules, 0 errors, image `sha256:b271f339…bba2c270`. |
| Structural verification | Partial. Namespace names, rule identity, metadata, externals, and rule-body opcodes match. Sixteen `GREEDY_REGEXP` flags and the repeated imports do not. |
| Restricted proof | No whole-ruleset proof. The halt trailer and the dot-all newline split are demonstrated. |
| Finite runtime | The newline counterexample against `stage-d` is gone on the new candidate. Five samples agree. Most rules were not positively triggered. |
| Detection-semantic acceptance | No. The 16 greedy flags can still change which length is kept when two matches share an offset, and that case was not observed. |
| Byte or serialization identity | No. The new file is 54,095,960 bytes. The original is 53,811,513. |

## Tests

| Check | Result |
|---|---|
| pytest `tests`, `YARADEC_TEST_DSN` on `127.0.0.1:55432` | 195 passed, 1 deprecation warning, 6.45 s |
| ruff `src`, `tests`, and the Phase 19.2 scripts | clean |
| mypy `src` | clean, 74 files |
| Exact 4.5.2 sandbox compile | 2,507 results of 0 |
| Exact 4.5.2 dot-all scan | newline disagreement on `stage-d`, agreement on the new candidate |
| YARA 4.5.2 upstream `make check` | not re-run |
| 4.5.8 image rebuild | not run |
| Model training | not run |

Phase 19.3 kept this candidate. It showed that the 16 `GREEDY_REGEXP` flags
do not change match records for these automata. That record is
`docs/PHASE19_3_FINAL_ACCEPTANCE.md`. The acceptance table above is the
Phase 19.2 result.
