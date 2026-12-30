# Aligned compiler-evidence inputs v0.14

Completed recovery audits selected epoch 28: structural 33/96 validation and
23/96 test (56/192), composition 20/24, and older regression 612/615 validation
plus 613/615 test (1,225/1,230). No checkpoint met the 615-validation floor.
The case comparison rejected research promotion: 22 structural, four composition,
and five older-regression successes were lost relative to v0.13. The experiment
gained 15 other structural cases and all six previously failing composition
cases. All five old-suite failures are integer-modulo reuse; the four lost probe
cases are two-read addition and arithmetic chains. v0.13 remains trusted.
The complete reports are in `../YaraDec-Condition-67M-v0.14/`. All four checkpoints
and the run root were remotely verified, locally pruned, and published with their
archive receipts.

This experiment continues the local random-initialized lineage from v0.13
epoch 24. That parent recovered 63/192 structural development examples, 18/24
inspected composition probes, and all 1,230 older regression cases. Remaining
failures include wrong read widths, comparisons, operand slots, and loop forms.
These synthetic development results do not establish deployment readiness or
incremental recovery beyond the deterministic decompiler.

The input codec represents 30 complete opcode spellings and 60 operand-slot
spellings with the corresponding learned target-token embedding IDs. All other
ASCII evidence remains byte-for-byte recoverable. No compiler facts, instruction
offsets, control instructions, jumps, or slot-identity markers are removed, and
no source recovery is performed by this codec. All 5,177 existing examples
round-trip exactly; their targets and partitions are unchanged. Mean input length
falls from 321.63 bytes to 274.22 tokens, with a maximum of 801 tokens.

This opt-in migration uses `--resume-weights-only --retokenize-input`. It reuses
the parent's learned weights and resets optimizer state. No pretrained material,
new embedding rows, larger architecture, or new corpus is introduced. The model
remains 66,549,760 parameters. Four additional epochs (25–28 on this branch) use
learning rate 2e-5, reduced to 1e-5 at epoch 27. Sampling and semantic loss weights
are unchanged from v0.13; the interval replay hash is recomputed for the lossless
input encoding. This combined migration/optimization experiment is not a pure
causal comparison of input codecs alone.

All candidates receive validation-only beam-8 recovery checks. Selection targets
615/615 older-validation recoveries, then maximizes structural validation recovery.
The parent baseline is 37 structural validation recoveries. If the new run does
not preserve older cases and improve structural recovery, its selection must not
be described as a promotion over the parent. Full structural, inspected-probe,
and older-regression audits follow selection. No result auto-deploys the model.

An additional case-preservation comparison keeps v0.13 as the trusted baseline.
It compares every previously accepted identifier, not just aggregate scores,
across structural, composition, and older-regression audits. A research promotion
requires no previously verified case to be lost, all older regressions to pass,
and at least one new composition/structural recovery. The comparison checks that
the reports and complete journals describe the same checkpoint and unchanged
benchmarks. It never replaces the baseline or qualifies deployment automatically.
An unsuccessful candidate remains archived and can receive further experimental
training while the trusted baseline stays intact.

The comparison process waits for this run's completed review files, then writes
`baseline-comparison.json` into the run's review directory. The normal post-backup
commit includes it. Its two-hour wait is bounded; it does not launch model jobs,
alter training, or install a recurring service.

Only the parent's weights and state were retained from its verified checkpoint
archive, plus the checked-in run metadata. The optimizer remains available in
GitHub. The full compressed archive was downloaded for SHA-256 verification before
selective extraction; this saves local retained storage, not download bandwidth.
Storage reservation includes the optimizer that new training will create even
when the restored parent contains weights only. Completed checkpoints and reports
will be uploaded and remotely verified before local removal.
