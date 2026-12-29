# Local training continuation v0.9.3

Research artifact backup, not a deployment-qualified model release.

This batch continues the 66,549,760-parameter local scratch lineage from epoch 9
through epoch 12. It reuses the archived seed-6904 corpus and adds a reusable,
579-rule operand supplement. The original validation/test assignments are
unchanged. A separate composition challenge remains excluded from training.

The source branch is `codex/yara-local-model-lineage`. Reviewable reports are in
`artifacts/training/v093/`. The archive inventory, original paths, sizes and
SHA-256 values are in
`artifacts/github/local-training-v093-2026-12-28.jsonl` on that branch.

The seed-6904 corpus and parent epoch-0009 checkpoint are dependencies already
stored in `local-training-artifacts-2026-12-27`; this release does not duplicate
them. Restore only the needed run metadata, selected checkpoint and corpus.
Optimizer state is retained in each checkpoint archive.
