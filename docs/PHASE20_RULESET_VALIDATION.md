# Phase 20 — Ruleset-wide structural verification

This record is the whole-ruleset comparison of the original Mailstrix arena and
the frozen Phase 19.2 candidate. It does not replace the Phase 19.2 or 19.3
reports. No source file in `build/phase19_2/source-bundle/` was edited. No new
compiled artifact was produced. No model was trained.

## What was compared

| Artifact | SHA-256 | Role |
|---|---|---|
| Original Mailstrix arena | `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700` | Left side. Re-hashed before the audit. |
| `build/phase19_2/recompiled.yarc` | `0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e` | Right side. Re-hashed before the audit. |

Both sides have 16,093 rules, 89,288 strings, and the same 2,507 namespace
names. The candidate is the exact YARA 4.5.2 compile recorded in Phase 19.2.
This phase did not compile it again.

## Acceptance criteria

These classes were fixed before the counts below were kept. A raw rule-table
index is not an identity. A file offset of a condition regex is not an
identity. An `OP_OF` argument list is order-independent only when the two
sides push the same set.

| Status | Meaning |
|---|---|
| `exact` | Normalized condition, strings, metadata, tags, and verifier graphs match, including flags. |
| `normalized_nonobservable` | The only difference is an allowlisted `GREEDY_REGEXP` bit whose verifier graph matches. The allowlist is the 16 strings from Phase 19.3. |
| `restricted_semantic_proof` | One of the three proofs below, and no other difference. |
| `matching_relevant_discrepancy` | Any other structural or pattern difference. |
| `inconclusive` | Reserved. The audit did not need it after reference normalization. |

The three restricted proofs, and the assumptions they use:

1. **`of_set_order`.** YARA 4.5.8 `exec.c` `OP_OF` pops every argument until the undefined sentinel and counts how many matched. The boolean does not depend on order. The proof applies only when sorting those arguments makes the condition sequences equal.
2. **`hex_wildcard_opcode`.** A hex `??` is `MASKED_LITERAL` with mask 0 and value 0 in the original arena and `ANY` in the 4.5.2 candidate. `yr_re_exec` treats `ANY` as every byte, including newline, when `RE_FLAGS_DOT_ALL` is set. `scan.c` sets that flag from `STRING_FLAGS_DOT_ALL`. Mask 0 and value 0 matches every byte. Both strings must have `DOT_ALL`, and every other reachable opcode byte must match. A different wildcard byte stays a discrepancy. The local compiler emits `ANY` for `{ 61 ?? 62 }`, so this is a compiler encoding difference on a recovered `??`, not a dropped byte.
3. **`literal_regexp`.** A verifier that is only `LITERAL` bytes plus `MATCH`, a payload of those same bytes, and a flag delta of exactly `STRING_FLAGS_LITERAL`. A backward program must be the reversed payload. No Mailstrix rule met that test.

Phase 19.3's greedy-flag proof is unchanged and is not extended to other regexes.

## A. Structural result

`scripts/phase20_audit.py` wrote `build/phase20/rule-status.jsonl` (one row per rule) and `build/phase20/summary.json`.

| Status | Rules | Share of 16,093 |
|---|---:|---:|
| `exact` | 16,076 | 99.894% |
| `normalized_nonobservable` | 7 | 0.043% |
| `restricted_semantic_proof` | 5 | 0.031% |
| `matching_relevant_discrepancy` | 5 | 0.031% |
| Total | 16,093 | 100% |

The seven normalized rules are the Phase 19.3 greedy strings: Prometei, the Outlook phish rule, WaterBug and its yaraforge copy, Crescent, Horuseyes, and Dwagent. Each rule's only reason is `greedy_flag`.

The five restricted proofs:

| Rule | Reason |
|---|---|
| `WEBSHELL_HAFNIUM_CISA_10328929_02` and the yaraforge copy | `hex_wildcard_opcode` on `$s1` |
| `WardenStealer_Unpacked_AntiVM_CPUID_SMBIOS` | `hex_wildcard_opcode` on the four hex strings whose graphs differ |
| `EXT_NK_GOLDBACKDOOR_injected_shellcode` and the yaraforge copy | `of_set_order` |

The Goldbackdoor condition is `3 of (...)`. Both arenas push the same five strings. The original order follows the string table. The candidate expands the anonymous `$` before `$log_file_name`. The set and the threshold match.

The five unresolved discrepancies:

| Rule | What differs |
|---|---|
| `WEBSHELL_JSP_By_String` and the yaraforge copy | String 20, `$jstring21`. Forward graph has 11 reachable instructions on the original and 10 on the candidate. The original has one more `LITERAL` before a greedy repeat. The backward graphs match. The recovered source is a quantified escape whose 4.5.2 compile is the shorter graph. |
| `SUSP_VulnDriver_HP_Hardware_Diagnostics_Etdsupp_May23` and the yaraforge copy | String 2, `$s3`. Forward graphs match, including operands. Backward graphs have 37 and 36 instructions. The repetition frame is not in the same place. |
| `DEADBITS_Watchdog_Botnet` | String 25, `$payload`. The original forward program is eight `LITERAL` instructions equal to the candidate payload. The backward program is not that payload reversed. The candidate has `STRING_FLAGS_LITERAL` and no verifier. Modifiers are `ascii` and `nocase` on both sides. The condition pushes the same string. |

These five are not declared equivalent. No source edit was made to force them together.

An earlier draft of the comparator treated `OP_MATCH_RULE` immediates as semantic values. Those immediates are rule-table indexes and differ because rule order differs. That run marked every rule as a condition discrepancy and was discarded. The counts above are from the run after indexes are replaced with `(namespace, identifier)`.

Condition regexes are `RE` objects in section 7: a packed `uint32` flags word, then code. Comparing the relocation offset marked 17 rules as unsupported. Comparing flags plus the reachable program cleared those 17. They are in the exact count.

## B. Comparator independence

`src/yaradec/verification/ruleset_diff.py` does not import the symbolic executor or the source renderer. It does use the project arena parser, the condition decoder, and the pattern opcode widths. Those widths are transcribed from the YARA 4.5.8 headers. A separate file is not, by itself, an independent implementation.

`tests/test_phase20_diff.py` checks that the comparator rejects a changed constant, a changed literal, a swapped rule reference, an `ascii`/`wide` modifier, a greedy flag unless the Phase 19.3 allowlist is supplied, a condition regex whose program differs, an `and`/`or` change, a swapped `or` branch, a `math.abs`/`math.min` call, an integer external versus a string external, an `OP_OF` set that drops a member, a hex `??` rewritten as a fixed byte, and a regexp flag that remains visible when the bytes match. The same regex in two files whose code offsets differ stays exact. Thirteen tests passed.

## C. Runtime

The signed attestation still names boot id `4e3a9002-b393-459f-9480-3e92f66f58e3`, image `sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270`, and expiry `2026-12-04T22:02:11.906317+00:00`. This session re-read the boot id and the image id on the VM before the scan. They match. The isolation suite was not re-run.

Both arenas were scanned with `/opt/yaradec/exact-scanner` inside that image. `fast_mode` is false. The engine reported YARA 4.5.2, commit `688268d83983a0d61bb68ef3d8dfd28102b7d1b4`, arena version 21. Limits were 6 GiB, 6 GiB swap, 4 CPUs, 256 pids, network none, read-only root, capabilities dropped, `no-new-privileges`, user 10001. Externals were the seven compile-time slots: six empty strings and `VBA=0`.

Budget: nine samples, one external assignment, then a stop. The samples are an empty file, 64 zero bytes, an `MZ` prefix, an ELF magic prefix, a ZIP local-header prefix, two short HTTP-shaped buffers (one with a newline in the wild byte), the PDB name carried by the HP rule's literal, and a five-byte escape that the recovered JSP pattern accepts. The `MZ`, ELF, and ZIP prefixes were not accepted by a module parser. They are not described as valid PE, ELF, or ZIP files.

| Result | Value |
|---|---|
| Samples | 9 |
| Raw rule-array equality | 0 / 9 |
| Semantic diffs after dropping string indexes and matched bytes | 0 / 9 |
| Scan errors | 0 |
| Warnings | 0 |
| `formal_equivalence` | false, as the scanner always writes |

Raw inequality is the compiler string index. Rule decisions, string identifiers, offsets, lengths, and xor keys agreed on every rule, including rules whose condition was false.

The HTTP-shaped buffer and the newline variant both produce one `$s1` hit of length 11 on Hafnium, on both arenas. The rule condition stays false. That is a runtime check of the hex-wildcard proof, not a new proof. The PDB literal hits `$s2` at length 11 on both sides and does not reach the HP regex whose backward graph differs. The five-byte escape hits `$jstring21` once at length 5 on both sides. The rule condition stays false. That sample sits in the overlap of the two automata. It does not show that the extra original literal is dead.

Empty and zero files produced no string hits. The other samples produced string hits in 2 to 24 rules. Most rule decisions are a single match. This is not coverage of 16,093 conditions.

The nine-sample container took about 61 seconds, including startup. The four-sample attribution pass took about 26 seconds. Peak container memory was not sampled. OOM was not observed at 6 GiB.

Phase 19.2's five dot-all samples and Phase 19.3's sixteen greedy witnesses stay in those reports. They were not scanned again.

## D. Coverage, with denominators

| Quantity | Count | Denominator |
|---|---:|---:|
| Rules with exact normalized structure | 16,076 | 16,093 rules |
| Rules whose only difference is an allowlisted greedy flag | 7 | 16,093 |
| Rules with a restricted proof and no other difference | 5 | 16,093 |
| Rules with an unresolved pattern discrepancy | 5 | 16,093 |
| Rules positively shown to match on the nine samples | not counted as a proof | 16,093 |
| Rules with at least one string occurrence on at least one sample | not totaled across samples; per-sample string-hit rules are 0, 0, 19, 6, 20, 24, 22, 3, 2 | 16,093 |
| Strings | 89,288 | 89,288 on each side |
| Strings with a new positive witness in this phase | the Hafnium `$s1`, the HP `$s2` literal, and the JSP `$jstring21` on the samples above | 89,288 |
| Runtime disagreements | 0 | 9 samples |

Original string-flag census, from the arena rather than from the scan:

| Flag | Strings | Share of 89,288 |
|---|---:|---:|
| hex | 12,420 | 13.91% |
| nocase | 5,413 | 6.06% |
| wide | 26,320 | 29.48% |
| regexp | 1,820 | 2.04% |
| fullword | 30,542 | 34.21% |
| dot_all | 12,422 | 13.91% |
| greedy | 1,230 | 1.38% |
| xor | 211 | 0.24% |
| base64 | 250 | 0.28% |
| base64wide | 25 | 0.03% |
| chain part | 25 | 0.03% |

Private rules: 63 / 16,093. Global rules: 0 / 16,093. Externals on both sides: `filepath`, `filename`, `extension`, `filetype`, `file_type`, `owner` (strings) and `VBA` (integer). Those are the compile-time slots. They are not a production scan environment.

A string occurrence is not a rule proof. A scan of a file is not evidence that every pattern in a non-matching rule was exercised. The import duplication recorded in Phase 19.2 (379 original `OP_IMPORT` opcodes versus one copy per namespace file on the candidate) was not re-measured and is not claimed to be scan-time idempotent.

## E. Holdout

The frozen public inventory `build/phase16/public-artifacts/inventory.json` contains one arena version 21 artifact, Mailstrix. The other four are versions 76, 65, 224, and 228. No second compatible compiled artifact was analyzed. Project fixtures were not relabeled as a holdout. This item is `NOT RUN`.

## F. Security

Native execution stayed on the attested VM. The Mac Docker toolchain was not used for these scans. The attestation's isolation digest was not edited. The twelve isolation probes were not repeated. The private signing key was not read. Recovered rules were not published.

## G. Performance

| Step | Wall time | Memory |
|---|---:|---|
| Structural audit, both loads and the comparison | about 74 s | not sampled |
| Nine-sample differential scan, including container start | about 61 s | 6 GiB limit, no OOM observed |
| Four-sample target attribution | about 26 s | same limit |

## H. Tests this session

| Check | Result |
|---|---|
| `tests/test_phase20_diff.py` | 13 passed |
| `pytest tests` with `YARADEC_TEST_DSN` on `127.0.0.1:55432` | 202 passed, 9 errors, 1 deprecation warning, 6.26 s |
| The 9 errors | `psycopg.OperationalError`: connection refused on port 55432. They are not passes. |
| ruff `src`, `tests`, and the Phase 20 scripts | clean |
| mypy `src` | clean, 75 source files |
| YARA 4.5.2 `make check` | not re-run |
| YARA 4.5.8 image regressions | not re-run |
| Isolation suite | not re-run |

## I. Decision

| Claim | Status |
|---|---|
| Source reconstruction of the 16,093-rule bundle | `PASSED` for the frozen Phase 19.2 bundle. Not regenerated here. |
| Exact recompilation under YARA 4.5.2 | `PASSED` for the frozen candidate hash. Not repeated here. |
| Normalized structural correspondence | `PARTIAL`. 16,076 / 16,093 exact, 7 greedy-normalized, 5 restricted proofs, 5 unresolved. |
| Pattern semantic equivalence | `PARTIAL`. The five unresolved rules are pattern differences. |
| Condition semantic equivalence | `PARTIAL`. Conditions match on the exact rules and on the hex-wildcard rules. Goldbackdoor matches up to `OP_OF` order. Watchdog's condition names the same string. |
| Module and external compatibility | `PARTIAL`. External names and types match. Module behavior was not confirmed. The three magic-prefix files are not valid module inputs. |
| Restricted proofs | `PASSED` only for the 16 greedy strings, the three hex-wildcard rules, and the two `OP_OF` permutations, under the assumptions above. |
| Finite runtime agreement | `PARTIAL`. 0 semantic diffs on 9 samples and 0 scan errors. Historical 19.2 and 19.3 witnesses are separate. |
| Behavioral coverage | `PARTIAL`. String hits were observed. Positive rule coverage was not measured as a proof, and most rules were not positively triggered. |
| Whole-artifact semantic acceptance | `INCONCLUSIVE`. Five matching-relevant pattern differences remain, and finite agreement is not a universal proof. |
| Byte identity | `FAILED`. The files differ in size and hash. |

No claim of universal equivalence is made. The deterministic decompiler produced the candidate. The local model was not required for this comparison and was not trained again.
