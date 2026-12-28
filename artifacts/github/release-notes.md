Backup of the local scratch-model training lineage: six synthetic corpora and
all archived model runs, checkpoints, optimizer state, deployment bundles, logs,
and audits. This is a research backup, not a qualified model release.

163 archives total 54,750,320,142 compressed bytes. Every asset's size and GitHub
SHA-256 digest matches the versioned manifest. Local model and corpus directories
were removed only after verification.

Source, configs, manifest, and recovery instructions are on
[codex/yara-local-model-lineage](https://github.com/shreynath/YaraDec/tree/codex/yara-local-model-lineage).
See [backup and recovery instructions](https://github.com/shreynath/YaraDec/blob/codex/yara-local-model-lineage/artifacts/github/README.md).

Use `scripts/restore_training_artifact.py --asset <exact-asset-name>` to restore
individual units with hash verification. Download only the corpus and checkpoint
needed for the next task.
