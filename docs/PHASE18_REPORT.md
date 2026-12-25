# Phase 18 report

## Result

The Mailstrix ruleset now renders as 16,093 rules in 2,445 namespace files. That is source rendering, not a fully verified recovery. Exact recompilation and native scanning were not run. The file is untrusted, the only attested sandbox on record is a YARA 4.5.8 gVisor image for a Linux host, and this machine is not that host.

The frozen Phase 16 first pass and the Phase 17 measurements are unchanged. Phase 17 stopped at 15,998 rendered rules, 95 render failures, and 167 unsupported strings.

## Phase 17 audit

Checked against `build/phase17/mailstrix-recovery.json`, `build/phase17/mailstrix-independent.json`, and a fresh decode:

| Property | Phase 17 record | This phase, before the graph fix |
|---|---|---|
| SHA-256 | `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700` | same file |
| Size | 53,811,513 | same |
| Relocations | 1,839,584 | same |
| Rules / strings / namespace records | 16,093 / 89,288 / 2,507 | same |
| Condition instructions | 461,402 | same |
| Unsupported strings | 167 | 167, all with unreachable-instruction errors |
| Rules blocked by those strings | reported as 95 render failures | 94 rules blocked by a non-fragment unsupported string |

The 95th Phase 17 render failure is not one of those 167 strings. After the string failures were removed, one rule still failed: `APT_MAL_RU_Snake_Malware_Queue_File_May23_1` in `sigbase-yara_mixed_ext_vars.yar`. Its condition is one line, 188 characters, with 10 `{` and 10 `}`. The braces are regex quantifiers. A guard written for model proposals rejected any `{` in a rendered condition.

One `pytest tests` run in this phase: 190 passed, including the nine PostgreSQL tests on the disposable UTF-8 cluster at `127.0.0.1:55432`. Implementation hash, excluding docs, caches, and `build/`: `62673a1a58296bbe1628cf6c00df08ccac5fc8aa629e0c0d7ac2575768af333e`.

## Failure taxonomy

All 167 unsupported strings were the same defect, not 167 defects.

YARA emits each regexp as forward code ending in `MATCH`, then backward code ending in `MATCH` (`yr_re_ast_emit_code` in 4.5.2 and 4.5.8; `re.h` matches, and the `re.c` diff is pointer-cast style plus a paranoid stack check). An Aho-Corasick atom points inside one branch. The branch's siblings are reachable from the program's first instruction, often a `SPLIT` a few bytes earlier, and unreachable from the atom.

Example, verified against a local `/Start|Stop/` compile: the atom points at the `S` of `Start`. Four bytes earlier is `SPLIT_A` with offset 17, which also enters `Stop`. Starting at `S` makes `Stop` unreachable. Starting at the split builds the graph.

The old indexer stopped at the first non-opcode byte (`0x00` at RE_CODE offset 169,746) and then left later atoms unexpanded. A walk that resyncs at the next Aho-Corasick code pointer covers the section:

| Measurement | Value |
|---|---|
| RE_CODE size | 3,437,923 bytes |
| Aho-Corasick code anchors | 17,396 |
| Programs | 14,940 |
| Resyncs across non-instruction gaps | 10 |
| Anchors lying on an indexed instruction | 17,396 / 17,396 |
| Time for that walk | 2.186 s |
| `Start` literal at 2,823,426 maps to | program start 2,823,398 |

The unreachable literals were the other alternatives, not dead code and not a second program. They are kept. Nothing inside a program is deleted.

After the indexer change, a fresh string inventory reports 0 unsupported strings and 0 rules blocked by a string.

## The remaining render failure

The brace guard is now limited to newlines. Model proposals still reject braces in `model_adapter._validate_condition` before they are rendered. A regression compiles `"aaa" matches /a{1,3}/`, renders a condition that still contains `{1,3}`, and agrees with the original on `b"a"`, `b"aa"`, `b"aaa"`, and `b"aaaa"`. A fixed repeat such as `/a{2}/` is rendered as `/aa/`; that is a spelling difference the sample comparison accepted, and it is not claimed to be the author's source.

## Namespace bundle

`build/phase18/mailstrix-bundle/` holds 2,445 files, 23,239,241 bytes, one file per namespace that contains a rule. The arena summary has 2,507 namespace records; the bundle does not invent files for records with no rules. Filenames are an index, a content hash, and a sanitized namespace label. The manifest maps each file back to the compiler namespace.

| Bundle fact | Value |
|---|---|
| Rules rendered | 16,093 / 16,093 |
| Failed rules | 0 |
| Imports | dotnet, pe, hash, math, console, elf, string |
| Externals that must be supplied | filepath, filename, extension, filetype, file_type, owner, VBA |
| Cross-namespace rule references | 0 |
| Rule references whose name occurs in more than one namespace | 8 |
| Exact recompilation | not run |
| Native scan | not run |

YARA namespace identity is a compiler input. Each file is rendered with that namespace cleared, and the manifest keeps the real name. Rule references are bare identifiers. Eight of them name a rule that also exists in another namespace, so a later compile could bind the wrong rule. They were not rewritten.

Recovered rule text is under `build/`, which is gitignored. It is not copied into docs or a release package.

## Version and sandbox

No 4.5.2 `yarac` was built. The pattern-code comparison used the published 4.5.2 and 4.5.8 `re.c` / `re.h`, plus `yara-python` 4.5.4 for the small regression. A 4.5.8 structural parse still does not prove 4.5.2 scanner behavior. The recorded attestation is `runsc` for YARA 4.5.8, commit `84b0e3cc…`, on `aarch64` Linux kernel `6.8.0-147-generic`. It is not a 4.5.2 attestation and it is not this Mac. Native validation of Mailstrix stays blocked.

## Model

No adapter was trained. The Phase 16 weights, logs, and held-out scores are unchanged.

The Mailstrix failures were a program-entry bug and a renderer guard. Both have deterministic fixes. There is no measured residue of missing typed IR on this file for a model to fill. Task A remains a comparison benchmark: the printer renders a complete expression, and the Phase 16 adapter does not. Training another free-text condition model was not justified.

Eight ambiguous rule names and the absent 4.5.2 runtime are not tasks for guessing source. External-variable values are not in the arena.

## What is still open

- Compile the bundle with a 4.5.2 `yarac` inside a resource-limited, attested sandbox, supplying the seven externals explicitly.
- Scan only in that sandbox, and do not treat finite agreement as whole-scanner equivalence.
- Decide the eight ambiguous rule names from rule indexes, which the rendered expression does not currently carry.
- APKiD remains a different serialization (`YARALzE\x00`). No legacy parser was added.
- Private-beta remains blocked. There is no operator approval and no external user.

## Tests

`pytest tests` with `YARADEC_TEST_DSN` set: 190 passed. New coverage: an alternation atom behind a four-byte gap expands to the split and renders `/(Start|Stop)/`; a condition regex quantifier survives rendering and matches the compiler on four samples.
