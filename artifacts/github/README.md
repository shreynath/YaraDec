# Training artifact backup and recovery

The `local-training-artifacts-2026-12-27` backup contains all six scratch corpora
and all model runs, epoch checkpoints (including optimizer state), deployment
bundles, logs, and audits that were under `build/scratch-synthetic/` and
`build/models/`. These local directories were emptied after upload verification.
Other `build/` outputs and local environments were outside this cleanup.

- Repository: https://github.com/shreynath/YaraDec
- Source branch: `codex/yara-local-model-lineage`
- Release: https://github.com/shreynath/YaraDec/releases/tag/local-training-artifacts-2026-12-27
- Manifest: [local-training-artifacts-2026-12-27.jsonl](local-training-artifacts-2026-12-27.jsonl)
- Inventory: 163 archives, 54,750,320,142 compressed bytes.

Every manifest entry records the original relative path, archive size, SHA-256,
release tag, and asset API URL. The full inventory was reconciled against GitHub:
163 unique entries, 163 uploaded assets, no missing assets, and all sizes/digests
matched. Draft-era browser URLs in historical records can be replaced by the
release tag above; restoration uses the release tag and asset name.

Recovery drills downloaded, hash-verified, and fully extracted the latest
`seed-6904-count-4100` corpus and the 67M v0.9.2 epoch-0009 checkpoint.
All temporary downloads and extracted copies were removed afterward.
Eleven focused tests cover verification-before-deletion and safe extraction.

## Restore only what is needed

Requires Python 3.13, authenticated `gh`, and `zstd`. From the repository root:

```sh
.venv/bin/python scripts/restore_training_artifact.py \
  --asset corpus--seed-6904-count-4100.tar.zst
```

The helper verifies archive size and SHA-256, validates extraction paths,
rejects links, and restores the directory at the manifest's original path.
Existing destinations are refused. Add `--verify-only` to download, verify, and
extract into temporary storage that is removed afterward. macOS AppleDouble
packaging metadata is accepted without permitting paths outside staging.

For the latest 67M training state, restore its run metadata first, then its epoch:

```sh
.venv/bin/python scripts/restore_training_artifact.py \
  --asset model--YaraDec-Condition-67M-v0.9.2--run-root.tar.zst
.venv/bin/python scripts/restore_training_artifact.py \
  --asset model--YaraDec-Condition-67M-v0.9.2--checkpoint--epoch-0009.tar.zst
```

Checkpoint archives contain an `epoch-NNNN/` directory, not the whole run.
Run-root archives contain run metadata and best-weight snapshots; their earlier
checkpoints are separate assets. Restore the corpus above as well to resume.
Restoration temporarily needs space for the compressed archive and extracted
files. Downloading the whole release would recreate the storage problem.

## Training status at archival

The latest research checkpoint is 66,549,760 parameters, v0.9.2 epoch 9.
It is **not deployment-qualified**: a partial validation audit exposed numeric
operand reuse errors in `numeric_and` and `shift_right`. The next research step
is an evidence-shape coverage audit before further training.

The earlier 44.5M v0.7 epoch 170 bundle passed 615/615 validation, 615/615 test,
and 800/800 development cases, but scored 819/820 on a subsequently inspected
holdout. These are synthetic-family results, not a claim of general deployment
readiness. Its artifact is
`model--YaraDec-Condition-45M-v0.7-epoch0170-deploy.tar.zst`.

## Keep future runs within local storage limits

Restore and reuse an existing corpus unless a measured coverage gap requires a
new one. Keep only the corpus and checkpoints needed for current work locally.
After a run finishes, create a distinct backup release and archive its completed
units with `scripts/archive_training_artifacts.py --prune`. Use `--match` to
limit archival to a completed run; never archive a directory being written by
training or evaluation. Each unit uploads and verifies before local removal.
Commit and push the appended manifest after each batch.

The script retries interrupted uploads. A failed upload leaves the source
directory intact. A successful invocation does not schedule future runs: there
is no recurring backup daemon installed. Invoke backup at each completed batch
before generating additional corpora or starting another training run.
