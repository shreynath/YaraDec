# Phase 17 compatibility matrix

Pre-adaptation rows are the frozen Phase 16 first pass. Post-adaptation rows
are measurements from this phase. Compatibility and recovery are separate
columns. A file can be structurally compatible and still not fully recovered.

| Artifact | SHA-256 | Format | Compiler | Pre-adaptation | Post-adaptation parser | Recovery | Structural check | Native |
|---|---|---|---|---|---|---|---|---|
| APKiD 3.2.0 rules | `fe0e4a98…8e25` | `YARALzE\x00`, not version 21 | `yara-python` plus `yara-python-dex` | Unsupported version | Not parsed as 4.5.8 | Not recovered | Not applicable | Not run |
| APKiD 3.2.0 trackers | `7b0dfd4d…337f` | Same family | Same | Unsupported version | Not parsed as 4.5.8 | Not recovered | Not applicable | Not run |
| APKiD 3.1.0 rules | `0bb7b41f…a585` | Same family | Same | Unsupported version | Not parsed as 4.5.8 | Not recovered | Not applicable | Not run |
| APKiD 3.0.0 rules | `0b7f7e25…e893` | Same family | Same | Unsupported version | Not parsed as 4.5.8 | Not recovered | Not applicable | Not run |
| Mailstrix ruleset | `f4a8624a…2700` | Version 21, 12 sections, 53,811,513 bytes, 1,839,584 relocations | Publisher manifest: libyara 4.5.2 | Resource limit | Accepted by the large-artifact profile | 16,093 / 16,093 expressions; 15,998 / 16,093 sources; 95 fail closed (94 regex-unreachable, 1 other) | Independent checker `valid: true` | Not run |

No new publisher was added in this phase.

YARA 4.5.2 and 4.5.8 share `arena.h`, `exec.h`, and `types.h`. `arena.c` in
4.5.8 validates relocation ranges and copies relocated pointers with `memcpy`.
Arena version 21 does not identify the compiler. The structural reader is the
4.5.8 parser. It does not prove 4.5.2 scanner behavior.

Full hashes and timings are in `docs/PHASE17_REPORT.md`.

Phase 18 does not replace this table. After the program-entry fix, the same Mailstrix hash renders 16,093 / 16,093 rules into 2,445 namespace files. Exact recompilation and native scanning were not run. The four APKiD rows are unchanged. Details are in `docs/PHASE18_REPORT.md`.

Phase 19 does not replace this table either. YARA 4.5.2 commit
`688268d83983a0d61bb68ef3d8dfd28102b7d1b4` was built in a separate image and
passed its own 17 tests. The Mailstrix source was not compiled with it, and
no 4.5.2 scan was run. Acceptance remains `RENDERED`. Details are in
`docs/PHASE19_EXACT_VALIDATION.md`.

Phase 19.1 compiled that source with the same 4.5.2 commit inside an attested
`runsc` sandbox. All 16,093 rules in 2,445 namespaces compiled. Structural
identity and whole-ruleset runtime verification do not hold. Details are in
`docs/PHASE19_1_MAILSTRIX_EXECUTION.md`.
