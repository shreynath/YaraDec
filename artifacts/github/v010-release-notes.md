# Local composition-training continuation v0.10

Research backup, not a deployment-qualified release.

The 66.5M-parameter local scratch lineage is trained on a reusable composition
curriculum with structurally disjoint validation/test partitions and replay of
earlier training examples. The existing 24-case composition challenge remains
excluded from training and is treated as inspected development evidence.

Source and review reports are on `codex/yara-local-model-lineage`, under
`artifacts/training/v010/` and `artifacts/training/YaraDec-Condition-67M-v0.10/`.
The inventory is `artifacts/github/local-training-v010-2026-12-29.jsonl`.

Dependencies are restored from the preceding backups: the seed-6904 corpus from
`local-training-artifacts-2026-12-27`, and the operand supplement, composition
probe and epoch-0012 parent checkpoint from `local-training-v093-2026-12-28`.
These reusable dependencies are not duplicated in this release.
