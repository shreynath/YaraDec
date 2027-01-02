# Alias and comparison continuation v0.19

The completed v0.18 epoch5 recovers 174/192 structural development cases
(90 validation, 84 test), 24/24 composition probes, and 1,230/1,230 older
regressions. Full case comparisons preserve all earlier references. Three
structural cases improved over the frozen 171-case reference; 18 remain.
`../research-reference.json` now records this trained reference and its verified
GitHub checkpoint receipt. This is not deployment qualification.

The token diagnostic samples 16 existing training rows per family and all
validation rows, without test rows. It finds remaining comparison, operand-slot,
and read-width errors, including training errors. These teacher-forced counts
are diagnostics, not successful end-to-end recovery rates. Twelve of the
18 failed structural cases involve nested booleans; other failures involve
numeric-size, shifts, masks, and string ranges.

One immutable supplement, `alias-comparison-v1`, adds 534 training rows:
192 nested booleans, 128 shifts, 96 masks, 64 numeric-size conditions, and
54 string ranges. A fixed-seed generator deliberately reuses offsets and values
and enumerates neighboring comparison operators. There are 189 complete pairs
and 473 distinct encoded evidence sequences. Filtering can retain one member
of a pair; this is ordinary supervised cross-entropy, not a contrastive loss.

Selection excludes the canonical structural patterns, exact conditions, and
encoded evidence of all 1,446 existing structural, regression, and probe
evaluation rows. It also excludes non-training structural hash partitions,
duplicate conditions, and excessive evidence repetition. No evaluation answer
is added to training. All 534 additions pass deterministic recovery, sampled
behavioral comparison, source-derived decoding constraints, and runtime length
limits. The coverage report records the pinned compiler image and data hashes.
Sampled behavioral agreement is not a proof of semantic equivalence.

The supplement occupies about 10 MiB locally; its verified GitHub archive is
266,477 bytes. It is backed up once and retained for reuse alongside the earlier
immutable corpora. Temporary compilation candidates have been removed. This
avoids creating and storing a replacement corpus for every training run.

The continuation restores only v0.18 epoch5 and its optimizer. Model capacity
remains 73,900,032 parameters, continuing the project's randomly initialized
lineage without pretrained weights or tokenizer. Four additional epochs (6–9)
use learning rate 1e-6. All earlier replay is retained; nested/shift replay rises
to four draws per row. There are 5,519 training rows, 96 validation rows, and
96 test rows, with 13,743 training draws per epoch. Decoder policy stays fixed
at two beam8 passes and at most 18 candidate verifications.

The bounded cycle selects checkpoints using validation only, preserving the
90 accepted structural validation cases and all 615 regression validation
cases. The selected checkpoint then receives full structural, composition,
and regression audits and per-case comparisons with v0.18. A candidate losing
any of the 174/24/1,230 retained successes cannot replace the research reference.
No candidate is automatically deployed. Independent external qualification
and incremental benefit beyond the deterministic core remain unproven.

Completed checkpoints and run files are uploaded to GitHub and removed locally
only after size and SHA-256 verification. Large archives now use verified
64 MiB pieces plus a descriptor containing the full archive digest. Interrupted
uploads can reuse verified pieces. The required restored parent is removed
after child progress and its recorded provenance confirm successful loading.

Run log: `build/v019-training-cycle.log`. Live training events:
`build/models/YaraDec-Condition-74M-v0.19/training.jsonl`.
