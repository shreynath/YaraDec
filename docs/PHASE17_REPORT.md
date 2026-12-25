# Phase 17 implementation report

## Executive result

Phase 17 made the Mailstrix compiled ruleset parseable and structurally
recoverable. It did not produce a complete-file recovery, a 4.5.2 runtime
proof, or a second trained adapter that beats the deterministic condition
printer.

The frozen Phase 16 first pass is unchanged. On that pass the Mailstrix file
stopped at the one-million-relocation ceiling, and the four APKiD files were
unsupported versions. Those records remain the pre-adaptation result.

Post-adaptation, the same Mailstrix bytes parse as a version-21, 12-section
arena with 1,839,584 relocations. An independent checker that does not import
the decompiler accepts the arena. Condition expressions are recovered for all
16,093 rules. Canonical source renders for 15,998 of those rules after the
namespace is supplied as compiler metadata. Ninety-five rules still fail closed
during source rendering. Native execution was not run. No exact-compiler
recompilation of the recovered source was run, because that would load rules
derived from an untrusted artifact into libyara without a current host-bound
attestation and without `--trust-compiled`.

The Phase 16 model still scores 0/50 on full-condition rendering. The typed IR
already contains the expression. The deterministic printer reproduces all 50
historical Task A targets. That is an analysis of the previously exposed test
split, not a new untouched model score, and it is not a claim that the model
improved. No successor adapter was trained. The ablation that changes the
outcome is the printer, not more LoRA steps on free-text conditions.

## A. Public binary compatibility

### Frozen Phase 16 cohort

| Artifact | Publisher | SHA-256 | First pass | Post-adaptation |
|---|---|---|---|---|
| APKiD 3.2.0 `rules.yarc` | APKiD | `fe0e4a98902da8db2bd0623e9aa2df5240265fa4b50642593fadf7f75dfd8e25` | Unsupported version | Still unsupported. Magic `YARALzE\x00`. Not a version-21 arena. |
| APKiD 3.2.0 trackers | APKiD | `7b0dfd4d9d07ef0743824d429fb7061377525c94d037b76137efb12f2edb337f` | Unsupported version | Same family. Not reparsed as 4.5.8. |
| APKiD 3.1.0 `rules.yarc` | APKiD | `0bb7b41fbacbb6a32f6aa87aac59b3acfa6b5f7eb255b7e2ef152876cb74a585` | Unsupported version | Same family. |
| APKiD 3.0.0 `rules.yarc` | APKiD | `0b7f7e255a93981f86616ff4082251cefaeca5953b5d1149835ce00a9783e893` | Unsupported version | Same family. |
| Mailstrix ruleset | Mailstrix | `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700` | Resource limit: 1,839,584 relocations above 1,000,000, and 53,811,513 bytes above 32 MiB | Arena accepted under the large-artifact profile. Partial source recovery. See below. |

No additional independently distributed compiled artifacts were acquired in
this phase. Further releases from these two publishers would not be new
producers.

### Mailstrix post-adaptation

Publisher manifest: libyara 4.5.2, generation `2026-11-27T23:04:01Z`. File size
53,811,513 bytes. Arena version 21. Twelve contiguous sections. Summary counts:
16,093 rules, 89,288 strings, 2,507 namespaces. Relocation tail: 14,716,672
bytes, 1,839,584 entries. Condition code: 2,479,606 bytes, 461,402 instructions.
String census from the record walk: 12,420 hex and 1,820 regex records.

| Stage | Result | Time | Peak RSS |
|---|---|---|---|
| Compact parse, large-artifact profile | 1,839,584 relocations accepted | about 0.37 s | about 140 MB after parse |
| Unique-site check | No duplicate sites | 0.272 s | about 324 MB |
| Rule-set decode | 16,093 rules; 167 strings in 94 rules unsupported at string level | 33.006 s | included in later peak |
| Disassembly | 461,402 instructions | 1.818 s | 962,002,944 bytes |
| Condition recovery and namespace-canonical render | 16,093 / 16,093 expressions; 15,998 / 16,093 sources rendered | 37.611 s | 1,089,503,232 bytes |
| Independent arena check | `valid: true` | 0.95 s | not separately recorded |

The 95 render failures are fail-closed. A second pass classified 94 as compiled
regex graphs with unreachable instructions and 1 as a different render error.
The text of that one error was not retained. None of the 95 was accepted.
Source text was not written to disk.

Complete-file status: not recovered. Exact compilation: not run. Native
validation: not run. Structural arena check: passed, within the independent
checker's stated scope (header, section bounds, relocation source and target
bounds, summary counts, condition-instruction widths, jump boundaries, a
terminal halt, and selected record fields). That scope is not scanner
equivalence and is not a 4.5.2 behavioral proof.

### Version boundary

`arena.h`, `exec.h`, and `types.h` are identical between the downloaded YARA
4.5.2 and 4.5.8 sources. `arena.c` differs: 4.5.8 checks relocation ranges and
copies relocated pointers with `memcpy`; 4.5.2 writes them by dereference and
omits some of those checks. Opcode layout matches. Arena version 21 does not
identify the compiler. The local `third_party/yara-v4.5.8` `arena.c` matches
the downloaded 4.5.8 file. The 4.5.8 parser is an appropriate structural reader
for this file. It is not a 4.5.2 runtime oracle. `select_backend` still returns
only `classic-4.5.8/v1` for version 21 and 12 sections.

### APKiD

The four files are not version-21 arenas. The 3.2.0 rules file begins
`YARALzE\x00`. Treating byte 4 as an arena version produces a non-contiguous
layout. APKiD publishes these files through `yara.save()` on `yara-python`
linked with `yara-python-dex`, a DEX-patched YARA line historically based on
3.11. YARA 3.11's arena version is a different header. No source-backed layout
for the 8-byte magic was established, so no legacy parser was added. Static
inspection with that limitation is the result. Full recovery is blocked until
a DEX-patched compiler and runtime can be reproduced and tested.

## B. Large-artifact performance

Hard caps, which a caller cannot raise: 256 MiB per file and 8,000,000
relocations. Profiles:

| Profile | File | Relocations | Who can select it |
|---|---|---|---|
| `standard` (also the historical research default) | 32 MiB | 1,000,000 | CLI `--profile standard` |
| `large-artifact` | 128 MiB file and input, 256 MiB total | 4,000,000 | Operator CLI or `YARADEC_RESOURCE_PROFILE` |
| `research-exhaustive` | 256 MiB | 8,000,000 | Same operator path |
| `interactive` / `standard-batch` | 32 MiB | 1,000,000 | Default worker |

`AnalysisRequest` is `extra=forbid` and has no profile field. An API client
cannot select the large profile. A large-profile worker rejects interactive
jobs because the policy is part of the job fingerprint.

Controlled synthetic fixtures, not independent artifacts
(`build/phase17/scale.json`):

| Profile | Relocations | Status | Seconds | Peak RSS |
|---|---|---|---|---|
| standard | 100,000 | parsed | 0.017 | 73,220,096 |
| standard | 500,000 | parsed | 0.088 | 73,220,096 |
| standard | 1,000,000 | parsed | 0.172 | 73,220,096 |
| standard | 2,000,000 | ResourceLimit | 0.001 | rejected before a full parse |
| large-artifact | 2,000,000 | parsed | 0.346 | 153,862,144 |
| research-exhaustive | 4,000,001 | parsed | 0.680 | 281,952,256 |

A relocation that names buffer 99 is rejected. These synthetic tails repeat one
valid null site, so duplicate-site detection is expected. Unit tests cover a
100,000-entry compact parse, the standard ceiling, the large profile past one
million, a hard-cap `ValueError`, a bad target buffer, an extreme site, a tail
whose length is not a multiple of eight, cancellation, and progress callbacks.

The previous 65.42 artifacts/s figure is a small-fixture worker measurement. It
does not describe this file. One Mailstrix recovery used about 1.1 GB RSS and
about 38 seconds for condition recovery after a 33-second decode, on this
machine, in one process. That is not a throughput promise.

Worker integration: `inspect` and `recover` take `--profile`. The worker reads
`YARADEC_RESOURCE_PROFILE` and defaults to `interactive`. Production recovery
omits the condition-disassembly list when it would exceed 4,096 instructions,
so a large job does not serialize 461,402 instructions into the result. The
default service still rejects a 53.8 MB upload.

## C. Model development

The Phase 16 adapter was not overwritten.

| Item | Recorded value |
|---|---|
| Base | `mlx-community/Qwen2.5-Coder-1.5B-Instruct-4bit`, revision `b3252a2f97102b1fb1571fec2c9b27219a8536be` |
| Base weight SHA-256 | `daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58` |
| License | Apache-2.0 |
| Supervised records | 3,000 (1,000 each of Tasks A, B, and C) |
| Unused Task D records | 1,000 bytecode-to-IR examples |
| Split | 2,100 / 450 / 450, structure-grouped |
| Training | MLX QLoRA, rank 8, 8 layers, 400 iterations, sequence length 512, seed 458 |
| Wall time / peak RSS | 120.86 s / 1,208,778,752 bytes |
| Saved steps | 100, 200, 300, 400 |
| Selected adapter SHA-256 | `8a23a2d066eeaa3f5e292f9a5f7508b6af0459030855c7fce3d574d26fbe244d` (step 100) |

Validation loss from `training.log`: step 50 is 0.701 and is the minimum. It
was not saved because `save_every` is 100. Step 100 is 0.850. Later validation
loss stays higher while training loss falls toward 0.001–0.03. That is
overfitting. Step 100 is the earliest saved checkpoint, not the validation
minimum. The Phase 16 report compared step 100 with step 400 using the held-out
test set, so that split is contaminated for model selection. It is preserved
as the historical result. No new split was trained against, because no
successor training run was started.

### Task A classification

On the frozen 50-example evaluation (`max_tokens` 160, temperature 0):

| Class | Count |
|---|---|
| Compile failed | 30 |
| Compiled, not identical | 18 |
| Output at the 160-token cap or unclosed JSON | 2 |

Output length: minimum 17, maximum 160, mean 38.46 tokens. The cap explains
two failures. It does not explain the other 48. The common mismatch is a
different operator or quantifier (`#`, `@`, `!`, `and`, `or`, `for`), not a
truncated condition.

`build/phase17/task-a-deterministic.json` records that
`expr_from_dict` plus `render_expression(..., boolean=True)` matched all 50
historical targets. The model was being asked to spell an expression the
printer already renders from the typed IR.

### What was not trained

A second LoRA run was not started. More free-text steps were the overfit path,
and the measured Task A failure is not missing capacity. A new adapter would
need an untouched split and a frozen config before any test score. That run
would not change the public-binary recovery, which did not depend on the model.
The optional model path remains the Phase 16 adapter for localized repair and
explanation. Full-condition rendering, when the typed IR is complete, is the
deterministic printer. Model text still cannot bypass compiler and structural
gates.

Task B remains 33/50 compiler-identical repairs on the historical split. The
17 failures were not re-labeled. Task C remains 50/50 on the implemented gate:
the condition string matches, `threat_attribution` is null, and `summary` is a
string. That gate does not check omissions, quantifier meaning, module
semantics, or false statements about scanning. It is not a claim of explanation
accuracy beyond those three checks.

## D. Comparison

| System | Task A on the historical 50 | Task B | Task C gate | Public-file recovery |
|---|---|---|---|---|
| Deterministic printer from typed IR | 50/50 exact condition text | Not the repair path | Not the explanation path | 15,998 / 16,093 Mailstrix sources rendered; 95 fail closed |
| Untuned base | 0 accepted in the Phase 16 0/30 schema check | 0 accepted in that check | 0 accepted in that check | Not used |
| Phase 16 adapter | 0/50 accepted | 33/50 | 50/50 on the narrow gate | Not used for Mailstrix |
| Phase 17 adapter | No run | No run | No run | No run |
| Hybrid | Printer covers complete IR. Adapter remains optional for repair and explanation. | Historical 33/50 | Historical 50/50 on the narrow gate | Model was not required and was not invoked |

## E. End-to-end system

The public-binary path that was executed:

1. Load the frozen Mailstrix object and confirm SHA-256
   `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700`.
2. Detect version 21, 12 sections, publisher compiler 4.5.2.
3. Decode 1,839,584 relocations under the large-artifact profile.
4. Recover 16,093 rule records, 89,288 string records, and 461,402 condition
   instructions.
5. Render canonical source for 15,998 rules. Fail closed on 95.
6. Independent structural check: valid.
7. Exact compilation: not run.
8. Sandbox native validation: unavailable. No attested gVisor host was used.
   The file was not loaded with libyara.

The model was not on this path. Where the IR is complete, the printer is the
source renderer. The 95 regex-graph failures are unsupported constructs, not
holes handed to the model.

Security boundaries kept: default API limit remains 32 MiB; untrusted API
clients cannot set the profile; downloaded packages were not executed; the
service was not exposed; private-beta remains blocked by the absence of
external users and operator approval.

Phase 16 verification completed in this session, before these parser changes
were treated as the new baseline: the nine PostgreSQL integration tests passed
on a disposable UTF-8 cluster (`postgresql://127.0.0.1:55432/yaradec_p16`).
The first attempt failed because `initdb --locale=C` created SQL_ASCII and
psycopg returned text as bytes. That was the cluster encoding, not a queue
defect. The regression suite `pytest tests -q --ignore=tests/production/test_service.py`
passed 179 tests. The earlier Phase 16 report's "170 passing, nine skipped"
figure is the pre-verification snapshot. Skipped tests were not counted as
passes. The pre-change source hash
`07d63fb48fd75410b06971ccffd6988f0bc294a0bc5697e6ae4fdb62191b9d93` remains the
Phase 16 freeze hash. The working tree now contains the Phase 17 parser and
recovery edits.

## F. Research completeness

| Objective | Status | Evidence | Limitation |
|---|---|---|---|
| Real compiled binary processing | Partial | Mailstrix parse, decode, 15,998 rendered sources, independent arena check | 95 rules unsupported; no compile; no native run; APKiD unexplained |
| Large-arena parsing | Implemented and measured | `src/yaradec/binary/parser.py`, `build/phase17/scale.json` | Hard caps remain; synthetic tails are repeated sites |
| Version-aware 4.5.2 backend | Not added | Header and opcode identity; `arena.c` safety diff | 4.5.8 structural parse is not 4.5.2 runtime proof |
| Local model training | Phase 16 adapter preserved. No Phase 17 training run | Training log, held-out JSON, deterministic 50/50 | Task A model score remains 0/50 |
| Full-condition reconstruction | Deterministic, when IR is complete | `expr_from_dict`, historical 50/50 | Not a model improvement; split was already exposed |
| Localized repair and explanation | Unchanged from Phase 16 | 33/50 and 50/50 on the narrow gate | Repair is synthetic; explanation gate is narrow |
| Exact compiler validation of Mailstrix | Not run | Security boundary | Would load untrusted derived rules |
| Runtime comparison | Not run | No current attestation | Do not treat as passed |
| Reproducibility | Phase 16 artifacts frozen; Phase 17 measurements under `build/phase17/` | This report | `build/` is gitignored |

### Success criteria

1. Real binary processing: partial Mailstrix recovery with a documented
   remainder (95 render failures, no 4.5.2 runtime, APKiD format unidentified).
   Not a complete validated recovery of an independently distributed artifact.
2. Trained model: no new training run. The sound negative result is that longer
   free-text training is the wrong lever. The deterministic printer matches the
   historical Task A targets. The Phase 16 adapter is unchanged.
3. Research integration: large-artifact profiles, compact relocation decoding,
   fail-closed render, optional Phase 16 model, and the existing acceptance
   gates. The default service limits and the prohibition on untrusted native
   loads are intact.

### Next work

Reproduce a source-backed reader for the APKiD `YARALzE` family, or stop at
static inspection. Close the regex-graph gap that blocks the remaining 95
Mailstrix rules, then compile and scan only inside an attested sandbox with an
explicit trust decision. If a successor model is trained, freeze the config,
select checkpoints from validation loss only, and score an untouched split once.
Do not train the 30B model on this machine. Do not use a cloud API.

## Files

- Parser and limits: `src/yaradec/binary/parser.py`, `src/yaradec/limits.py`,
  `src/yaradec/production/models.py`, `src/yaradec/production/discovery.py`,
  `src/yaradec/production/recovery.py`, `src/yaradec/cli.py`,
  `src/yaradec/service/worker.py`
- Scaling fixes: `src/yaradec/patterns/decoder.py`,
  `src/yaradec/patterns/atoms.py`, `src/yaradec/binary/structures.py`
- Independent checker: `src/yaradec/verification/independent_arena.py`
- Tests: `tests/test_large_arena.py`
- Measurements: `build/phase17/scale.json`,
  `build/phase17/mailstrix-recovery.json`,
  `build/phase17/mailstrix-independent.json`,
  `build/phase17/task-a-deterministic.json`
- Frozen and unmodified: `build/phase16/public-first-pass.json` and
  `build/phase16/model/YaraDec-IR-1.5B-v0.1/`
