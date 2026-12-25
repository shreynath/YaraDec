# Phase 19.3 — Greedy regex semantics and final Mailstrix acceptance

The Phase 19.2 candidate is unchanged. No source file was rewritten and no
model was trained. The original arena is still SHA-256
`f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700`.
`build/phase19_2/recompiled.yarc` is still SHA-256
`0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e`.
The VM boot id is still `4e3a9002-b393-459f-9480-3e92f66f58e3`, and the
attested image is still
`sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270`.

## What GREEDY_REGEXP does in YARA 4.5.2

`parser.c` sets `STRING_FLAGS_GREEDY_REGEXP` when the regex AST contains a
greedy `*`, `+`, `?`, or `{n,m}`. A fixed `{1}` is enough. Alternation alone
does not set it. Mixing greedy and ungreedy quantifiers is a compile error.

`scan.c` copies the flag into the `yr_re_exec` flags as `RE_FLAGS_GREEDY`.
`re.c` at tag 4.5.2 never reads `RE_FLAGS_GREEDY`. Branch preference is
already encoded by `SPLIT_A` versus `SPLIT_B` and by the greedy or ungreedy
repeat opcodes.

The flag is also the `replace_if_exists` argument of
`_yr_scan_add_match_to_list`. When a later confirmation has the same
`base + offset`, a set flag replaces the stored length and the function
returns without incrementing the match count. A clear flag keeps the first
length. Chained strings pass `false`, so the flag does not affect them.
None of the 16 strings are chained.

A length can change only when two confirmations share an offset and disagree
about length. That happens for an alternation such as `/a|ab/` on the bytes
`ab`: the short and long alternatives both match at offset 0. It also happens
for a one-character `ascii wide` pattern on `a\x00`, because the ASCII
confirmation has length 1 and the wide confirmation has length 2.

Exact YARA 4.5.2 `yarac` and `yara -C` in the attested image:

| Source | Input | Reported match |
|---|---|---|
| `/a\|ab/` | `ab` | offset 0, `a` |
| `/(a\|ab){1}/` | `ab` | offset 0, `ab` |
| `/ab/` | `ab` | offset 0, `ab` |
| `/(ab){1}/` | `ab` | offset 0, `ab` |

`/(expr){1}` sets the flag. For these expressions it does not change the
verifier graph. It changes the recorded length only in the first pair.
`tests/test_phase19_3.py` locks the same split, and the single-character
ASCII/wide split, on the test compiler.

## The 16 strings

All 16 original-only flags are listed in `build/phase19_3/greedy-inventory.json`.
Forward and backward verifier graphs match the Phase 19.2 candidate, with
jumps compared as relative offsets. Wrapping each recovered expression as
`(expr){1}` sets the flag and preserves that graph. The recovered expressions
contain no quantifier outside a character class. The original flag is what a
quantifier such as `{1}` would have left behind after the compiler unrolled
it. The unrolled automaton is what both artifacts contain.

| Family | Strings | Why the flag cannot change the record |
|---|---:|---|
| One alternative, one character length, ASCII only | 9 | One confirmation length. `replace_if_exists` has nothing to replace. |
| One alternative, wide and `fullword` | 1 | One wide length. The wide witness agrees at length 28. |
| Two alternatives of equal length, ASCII and wide | 3 | The alternatives do not accept each other's bytes. Odd positions reject NUL, so an ASCII confirmation and a wide confirmation cannot share an offset. |
| Three alternatives of different lengths | 3 | No shorter alternative accepts a prefix of a longer one, so two lengths cannot start at the same offset. |

None of the 16 conditions use `!`. Three rules use `#`. Replacement does not
change the occurrence count, so a length selection would not change those
counts either. The length itself does not vary for these automata.

Every string is `PROVEN_NONOBSERVABLE_WITHIN_MODEL`. The model is the 4.5.2
scanner behavior above plus the constraint check on the recovered automata.
It is not a claim that every regex in the ruleset ignores this flag. A
pattern such as `/a|ab/` shows the flag is observable when the structure
allows it. These 16 do not have that structure.

No `{1}` wrapper was added. It would set a bit without changing any match
these patterns can produce.

## Directed scans

Sixteen witnesses, one per string, were scanned with the original arena and
`build/phase19_2/recompiled.yarc` under the attested `runsc` image. YARA
reported version 4.5.2, commit `688268d83983`. Each batch used a 6 GiB limit.
A 2 GiB limit was killed. Scan errors were 0.

Raw `json_equal` disagreed on every sample because compiler string indexes
differ. After comparison by namespace, rule, string identifier, rule
decision, offset, and length, semantic differences were 0. Every witness
produced at least one string hit. The rule decision on most witnesses is the
broad `ESET_Not_Ms_PRIVATE` match; the target rule's own condition is often
false because it requires more than this one string. The string offset and
length still agreed.

This corpus exercises the 16 disputed strings. It does not exercise the other
16,077 rules. The five Phase 19.2 dot-all samples remain a separate finite
agreement. Finite agreement is not a proof that every rule matches on every
input.

## Acceptance

| Status | Result |
|---|---|
| `SOURCE_RENDERED` | Yes. The Phase 19.2 bundle, 16,093 rules. No further source change. |
| `EXACT_COMPILE_VERIFIED` | Yes. The Phase 19.2 artifact, 16,093 rules, 0 errors, 12 performance warnings. |
| `STRUCTURAL_MATCHING_PARITY` | Yes for the matching automata of these 16 strings and for the earlier rule-body comparison. The 16 flag bits still differ. That difference is outside the match record. |
| `FINITE_RUNTIME_AGREEMENT` | Yes on the 16 witnesses and the five earlier dot-all samples. Not a whole-ruleset behavioral claim. |
| `RESTRICTED_PROOF_VERIFIED` | Yes for the 16 flags, under the scanner model above. Not a proof of the other rules. |
| `DETECTION_SEMANTIC_ACCEPTED` | No as a claim about all 16,093 rules. The last known matching-relevant discrepancy is shown not to affect matches. Rules without a positive witness are not behaviorally accepted. |
| `BYTE_IDENTICAL` | No. |
| `FULL_ARTIFACT_ACCEPTED` | No. |

## Tests

| Check | Result |
|---|---|
| pytest `tests`, PostgreSQL on `127.0.0.1:55432` | 198 passed, 1 deprecation warning, 5.96 s |
| ruff `src`, `tests`, and the Phase 19.3 scripts | clean |
| mypy `src` | clean, 74 files |
| YARA 4.5.2 `yarac` fixture | `/a\|ab/` length differs from `/(a\|ab){1}/`; `/ab/` does not |
| Attested scan of the 16 witnesses | 0 semantic differences, 0 scan errors |
| YARA 4.5.2 upstream `make check` | not re-run |
| 4.5.8 image rebuild | not run |
| Model training | not run |
