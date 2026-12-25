# Phase 16 implementation report

## Executive result

Phase 16 completed the two concrete engineering programs without changing the
authoritative deterministic decompiler: it acquired and froze genuine public
compiled-YARA artifacts, and it trained, saved, reloaded, evaluated, and
integrated a real local YaraDec-IR adapter.

The public-artifact result is scientifically useful but negative for end-to-end
recovery. Four APKiD artifacts are outside the supported YARA 4.5.8 arena
format. The single header-compatible Mailstrix artifact is 53.8 MB and has
1,839,584 relocations, exceeding both production size and research relocation
ceilings. No public artifact was semantically recovered or natively loaded.

The model result is mixed. The selected adapter learned the output schema,
compiler-identical localized repairs, and grounded explanations, but failed all
50 full-condition Task A acceptance gates. It adds measurable value over the
untuned base on Tasks B and C and adds zero complete recovered files.

## Baseline preservation

The pre-change candidate is YaraDec 0.5.0rc1. The baseline freeze records the
product source hash
`07d63fb48fd75410b06971ccffd6988f0bc294a0bc5697e6ae4fdb62191b9d93`
and the Phase 15 evidence hash
`1ad31c9e954452ff4fa98e1dbd410d0fd97a2f73f46de1d1c4e401c0cbcf1227`.
Historical benchmarks and packages were not regenerated. The initial freeze
that accidentally included cache bytecode was retained separately rather than
silently erased; the corrected freeze excludes caches.

## Real compiled binaries

The acquisition pipeline used official PyPI JSON metadata for APKiD 3.2.0,
3.1.0, and 3.0.0, and the official GitHub release API/assets for Mailstrix. It
verified container and artifact hashes, inspected wheels without installation,
applied safe path/link/expansion checks, and stored bytes by SHA-256. It did not
execute downloaded code.

The result contains five unique Class A artifacts, five hashes, two producers,
and four releases. APKiD 3.2.0 contributed both `rules.yarc` and
`trackers.yarc`; the earlier releases contributed `rules.yarc`. Mailstrix
contributed the rolling `compiled.yac` plus its manifest. Exact hashes, sizes,
URLs, upload/generation times, and licensing notes are in
`PHASE16_PUBLIC_ARTIFACTS.md` and the inventory JSON.

The frozen first pass used static bounded inspection only. Its counts are:

- 5 artifacts acquired and evaluated.
- 0 supported production candidates.
- 4 unsupported-version candidates.
- 1 resource-limit candidate.
- 0 bounded structural successes, semantic recoveries, or native validations.

APKiD's legacy or patched serialization would require a source-verified,
separate backend with its own opcode and runtime evidence. Phase 16 did not
infer one from header bytes. Mailstrix demonstrates a real scalability gap;
raising the relocation ceiling requires measured parser hardening and a current
attested gVisor environment before untrusted native verification.

## YaraDec-IR model

The chosen base is the Apache-2.0
`mlx-community/Qwen2.5-Coder-1.5B-Instruct-4bit`, derived from
`Qwen/Qwen2.5-Coder-1.5B-Instruct` and pinned to revision
`b3252a2f97102b1fb1571fec2c9b27219a8536be`. The 828 MB local weight has
SHA-256 `daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58`.
No hosted inference or cloud training API was used.

The dataset has 3,000 compiler-verified supervised records: 1,000 each for IR
rendering, localized repair, and grounded explanation. It uses 2,100/450/450
train/validation/test examples, 1,000 unique compiled artifacts, 20 grouped
semantic structures, and no cross-split structure or compiled-hash leakage.
Task B contains 10% abstention negatives. A separate 1,000-record
disassembly-to-IR Task D set was not trained. Public artifacts are absent.

An initial ten-step smoke run saved and reloaded an adapter. The full bounded
run used a four-bit base, LoRA rank 8 on eight layers, batch 1, gradient
accumulation 4, 512-token sequences, seed 458, and 400 iterations. It completed
in 120.86 seconds, trained 2.638M parameters, used a measured peak footprint of
2.779 GB, and swapped zero times. Validation loss was best at the unsaved step
50 (0.701); the selected deployable checkpoint is step 100. The selected
adapter hash is
`8a23a2d066eeaa3f5e292f9a5f7508b6af0459030855c7fce3d574d26fbe244d`.

### Held-out comparison

The untuned base produced 0/30 schema-valid or accepted outputs in the balanced
baseline. The selected adapter's 150-example test subset produced 148/150
schema-valid and 83/150 accepted outputs:

- Task A: 0/50 accepted full conditions.
- Task B: 33/50 localized repairs accepted with identical condition bytecode.
- Task C: 50/50 explanations passed the implemented condition/no-attribution
  grounding gate.

Mean adapter generation time was 0.438 seconds, with 1.915 GB MLX peak memory
and 1.189 GB process peak RSS reported by the evaluation process. Full test loss
was 3.118. The final step-400 adapter was worse than step 100 in the controlled
comparison and was not selected.

The new held-out `Synthetic_000999` example supplies the concrete model demo.
The untuned base output was invalid. The trained adapter proposed the exact
missing operator; compilation succeeded and condition code was identical. Its
separate explanation preserved the recovered condition and made no threat
attribution. Generic generation still reports `accepted: false` until the
task-specific validator runs.

## Hybrid integration

The optional `yaradec model inspect`, `model generate`, and `model explain`
commands load only local base/adapter paths. MLX is imported lazily, so core
deterministic commands do not require it. Inference forces offline mode and
records base/adapter identity, hashes, prompt and candidate hashes, generation
configuration, timings, tokens per second, peak memory, schema status, and the
acceptance reason. It enforces message, prompt, token, time, and memory bounds.

The deterministic pipeline remains:

compiled binary → bounded detection and parsing → disassembly → typed IR →
deterministic source → optional model hypothesis → task-specific independent
validation → accepted output or explicit rejection.

The model cannot cause generic output to be silently accepted. Model failure
does not block deterministic CLI, SDK, API, or worker operation. No Linux model
serving claim is made.

## Complete workflow demonstration

Because no public artifact was both compatible and within current ceilings,
the full binary-to-source demonstration uses the permitted trusted Class C
held-out `Synthetic_000999.yarc`. It detected a version-21 arena, extracted one
rule, disassembled 39 instructions, reconstructed ten basic blocks and typed IR,
emitted canonical YARA, recompiled with exact YARA 4.5.8 commit
`84b0e3cc...`, and agreed on all 7/7 finite scan observations.

This result is explicitly not a public-binary recovery. The benign control used
ordinary local Docker for exact-runtime execution. The prior Phase 14 gVisor
evidence remains preserved, but Phase 16 did not claim it as a current,
host-bound public-artifact validation.

## Security, licensing, and deployment

No acquired compiled binary was loaded into unsandboxed libyara. Static parsing
remained bounded. Native verification of untrusted inputs still requires a
current accepted host-bound gVisor attestation; ordinary Docker is not a
substitute. Public services were not exposed.

Public artifacts, model weights, and training data have separate provenance and
licenses. Third-party compiled/recovered content is not redistributed. The
training set contains only project-generated Class C records. The model path
does not read production object storage, signing keys, or secrets.

The existing local API and workers were stopped during training to avoid
resource interference and then restored. Liveness and readiness returned
healthy. The model remains an optional macOS-local research feature rather than
a production worker dependency.

## Honest final status

1. **Deterministic decompiler research complete:** Yes for the declared YARA
   4.5.8/version-21 scope and demonstrated constructs; no claim of universal
   version or formal whole-scanner equivalence.
2. **Independent public-artifact evaluation complete:** Yes for the acquired
   APKiD/Mailstrix set and frozen compatibility/scale first pass. Practical
   public-binary semantic recovery was not demonstrated.
3. **Specialized local model trained and functional:** Yes. A real adapter was
   trained, saved, reloaded, evaluated offline, and integrated.
4. **Hybrid reconstruction provides measurable benefit:** Yes, narrowly, for
   compiler-identical synthetic localized repair and grounded explanation over
   the untuned base. No additional complete recovery was achieved.
5. **Original research objectives fulfilled:** Substantially but not fully.
   Deterministic recovery, local model training/inference, compiler-aware
   validation, and real-binary evaluation exist. A successful compatible public
   binary recovery and model-assisted complete-rule improvement remain open.
6. **Hosted private-beta requirements satisfied:** No. Phase 15's external
   governance/operator blockers remain, and Phase 16 neither hosted nor
   publicly exposed the service.

## Final verification

The nine PostgreSQL integration tests were not passing at the time of the
first Phase 16 write-up. They were skipped because `YARADEC_TEST_DSN` was
unset. They were run in the Phase 17 session against a disposable cluster on
`127.0.0.1:55432`. The first cluster was SQL_ASCII (`initdb --locale=C`), and
psycopg returned text as bytes. Recreating it with UTF-8 made all nine tests
pass. That was an environment defect, not a queue change. The regression suite
excluding that module passed 179 tests. Those counts replace the earlier
"170 passing, nine skipped" snapshot. The skipped tests were not treated as
passes. The public first-pass file and the Phase 16 adapter were not modified.
The source hash above is the pre-change freeze, not a hash of the Phase 17 tree.

## Remaining research priorities

The highest-value next work is a measured streaming/segmented parser experiment
for Mailstrix-scale relocation tables under current gVisor attestation, followed
by source-verified investigation of the APKiD format family. On the model side,
expand semantic-structure diversity and collect naturally occurring typed repair
failures before another run. Save checkpoints at the observed validation-loss
minimum and evaluate real-source repository-disjoint tasks. Do not enlarge the
model until data diversity, not capacity, is shown to be the bottleneck.

