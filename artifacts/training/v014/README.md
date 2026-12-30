# Aligned compiler-evidence inputs v0.14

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

Only the parent's weights and state were retained from its verified checkpoint
archive, plus the checked-in run metadata. The optimizer remains available in
GitHub. The full compressed archive was downloaded for SHA-256 verification before
selective extraction; this saves local retained storage, not download bandwidth.
Storage reservation includes the optimizer that new training will create even
when the restored parent contains weights only. Completed checkpoints and reports
will be uploaded and remotely verified before local removal.
