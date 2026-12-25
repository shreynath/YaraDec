# Phase 16 deliverable matrix

| Original objective | Existing implementation | Phase 16 result and evidence | Final status | Limitation |
|---|---|---|---|---|
| YARA compilation analysis | Exact 4.5.8 source/compiler study | `docs/PAPER_DRAFT.md`; pinned commit `84b0e3cc...` | Complete for target | Version-specific |
| Serialized arena and relocations | Bounded version-21 parser | Existing parser tests; public first pass | Complete for target | Mailstrix exceeds relocation ceiling |
| Condition VM disassembly | Exact opcode widths and CFG | 39-instruction held-out demo | Complete for covered emitters | Seven decoded-only operations remain |
| Pattern VM recovery | Pattern IR, graph reducer, inverses | Frozen Phase 8/9 evidence | Complete for demonstrated corpus | Restricted proof model |
| Canonical condition/source generation | Deterministic renderer | Class C exact workflow, 7/7 observables | Complete for supported inputs | Not verbatim source |
| Exact recompilation | Pinned YARA 4.5.8 container | `build/phase16/hybrid-workflow/report.json` | Complete on trusted control | Ordinary Docker, not current gVisor |
| Behavioral validation | Exact native comparison | 7/7 controlled observations | Complete on trusted control | Finite, not formal equivalence |
| Public binary acquisition | Intake framework | 5 Class A hashes, 2 producers, 4 releases | Complete | No compatible in-ceiling artifact |
| Frozen public evaluation | None before Phase 16 | Read-only `public-first-pass.json` | Complete | 0 semantic recoveries |
| Format compatibility inventory | Exact 4.5.8 declarations | 4 unsupported APKiD, 1 scale-blocked Mailstrix | Complete for acquired set | No legacy backend added |
| Local model dataset | Prior synthetic compiler corpus | 3,000 supervised + 1,000 experimental records | Complete at bounded scale | 20 structures, below aspirational 20k |
| Local model training | Disabled MLX config | Real 400-step LoRA, selected step 100 | Complete | Validation overfit after step 50 |
| Model inference | Prior Ollama experiment adapter | Optional offline MLX inspect/generate/explain | Complete on tested macOS host | Not enabled in Linux service |
| AI-assisted full rendering | Interface only | Task A 0/50 accepted | Not achieved | No full-rule model gain |
| Localized repair | Typed repair gates | Task B 33/50 compiler-identical | Demonstrated | Synthetic repair distribution |
| Grounded explanation | None | Task C 50/50 passed implemented grounding gate | Demonstrated | Limited controlled summaries |
| Hybrid improvement | None | Repair/explanation improve over 0/30 untuned base | Narrowly demonstrated | Zero incremental recovered files |
| Independent public runtime verification | Attested Phase 14 Linux host | Not rerun on public artifacts | Unavailable in Phase 16 | Untrusted native load prohibited |
| Production CLI/API/workers | Bounded local deployment | Services restored; model optional/lazy | Preserved | No hosted beta or public exposure |
| Reproducible research artifacts | Phase 14/15 packages | Model/research package and manifests | Complete | Base weights referenced, not bundled |
| Paper and documentation | Deterministic paper | Phase 16 model/public results and prior work added | Complete draft | Not externally peer reviewed |

## Claim separation

- Claim A, deterministic recovery: supported for the exact 4.5.8 constraints
  and demonstrated again on a trusted held-out control.
- Claim B, model capability: supported for compiler-identical localized repair
  and grounded explanation on held-out synthetic examples.
- Claim C, hybrid improvement: supported only for those bounded repair and
  explanation outcomes. It is not supported for complete-rule or public-binary
  recovery.

## Phase 17 addendum

The Mailstrix relocation ceiling in the row above is the frozen first pass.
Post-adaptation measurements are in `docs/PHASE17_REPORT.md`. They do not
replace this matrix. Complete public-binary recovery and model-assisted
full-condition rendering remain not achieved.

## Phase 19 addendum

Mailstrix source rendering is complete for 16,093 rules. Exact YARA 4.5.2 was
built and tested on its own suite. The recovered bundle was not compiled or
scanned, because this host has no gVisor attestation for that image. The
artifact is `RENDERED` and is not fully accepted. See
`docs/PHASE19_EXACT_VALIDATION.md`.

## Phase 19.1 addendum

The recovered Mailstrix bundle was compiled with exact YARA 4.5.2 in the
attested gVisor sandbox. 16,093 rules compiled. The candidate is not
byte-identical, ten rules differ in regex flags, and runtime agreement is
limited to three samples. The artifact is not fully accepted. See
`docs/PHASE19_1_MAILSTRIX_EXECUTION.md`.

## Phase 20 addendum

All 16,093 rules now have a structural status against the frozen Phase 19.2
candidate. 16,076 are exact under normalized identities, 7 carry only the
Phase 19.3 greedy-flag allowance, 5 have a restricted proof, and 5 pattern
discrepancies stay unresolved. Nine attested scans agreed semantically and
did not clear whole-artifact acceptance. Byte identity remains no. See
`docs/PHASE20_RULESET_VALIDATION.md`.

