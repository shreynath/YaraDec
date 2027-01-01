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
matched. Browser URLs reference the published release; restoration uses the
release tag and asset name.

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

For an explicitly weights-only continuation, `--checkpoint-weights-only` retains
only a checkpoint's `model.safetensors` and `state.json`. It still downloads and
hash-verifies the entire archive and validates every member path before selective
extraction. The optimizer remains available in the original GitHub archive.
Use matching checked-in run metadata and verify the weights against its audit;
do not download a run-root archive merely to obtain redundant best-weight copies.
The training-cycle storage estimate reserves room for new AdamW optimizer state
even when no optimizer file was restored.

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

Archives larger than 256 MiB now upload as 64 MiB content-addressed pieces. A
`.tar.zst.parts.json` descriptor is uploaded and verified only after every piece
passes remote size/SHA-256 verification. The receipt records the descriptor,
all part receipts, and the complete archive digest. Interrupted retries reuse
already verified pieces. Each upload attempt has a ten-minute timeout. Sources
are retained until the complete set verifies; a partial upload is not a backup.

Restore a multipart unit by passing its descriptor asset name to the same
restore helper. It verifies the descriptor against the receipt, downloads and
verifies one piece at a time, appends it to the archive and deletes that temporary
piece, then verifies the complete archive before safe extraction. This avoids
retaining all pieces plus a second assembled copy. Existing single-file archives
remain supported, including selective weights-only restoration.

## Bounded training cycles

`scripts/run_scratch_training_cycle.py` connects training, checkpoint selection,
source-hidden evaluation, verified upload, and local checkpoint cleanup. Run it
with the MLX environment, an existing research-backup release, a new output
directory in the configuration, and a restored parent checkpoint. Each cycle
allows one to five additional epochs, holds an exclusive cycle lock, and checks
that estimated checkpoint storage will leave at least 12 GiB free by default.
It reuses existing corpora instead of regenerating them. This lock coordinates
cycle-runner invocations; do not run a separate trainer or archiver against the
same output directory concurrently.

```sh
caffeinate -dimsu .venv-phase16-mlx/bin/python scripts/run_scratch_training_cycle.py \
  --config configs/NEXT_CONFIG.json --resume build/models/PARENT/checkpoints/EPOCH \
  --release-tag NEXT_BACKUP_TAG --publish-reports
```

Use `--completed-run` instead of `--resume` to finalize an already completed
run. Completed-run finalizers wait up to one hour for another cycle's upload
to finish; new training cycles refuse an occupied cycle lock immediately.
Add `--challenge-corpus PATH` for the separate composition challenge.
Reports are copied to `artifacts/training/RUN_NAME/` before archival. With
`--publish-reports`, only those reports and the backup manifest are committed
and pushed. A failed audit is recorded as a research result; it never triggers
deployment promotion. Interrupted audits retain their case journal and require
review before retrying under a new output name. Failed backup or push stops the
cycle. Corpora remain available for reuse until separately archived and pruned.

This is a finite runner, not a continuously scheduled training service.

New trainer processes also record progress every 250 optimizer steps, including
the current epoch's examples processed and running training loss. These are
progress indicators, not recovery scores. A trainer already running when this
logging change was installed continues with its original logging behavior.

For checkpoint selection using actual bounded-beam recovery, pass
`--selection-regression-spec PATH --minimum-regression-validation COUNT`.
Every candidate is evaluated on structural validation and the specified older
validation set. Candidates meeting the older-validation target are ranked by
structural recovery; otherwise older-validation recovery takes priority. Test
splits are excluded from selection. The chosen checkpoint receives the complete
audits afterward. The runner retains every selection report and case journal
in both the archived run and the checked-in review directory.

New archives use a 512-MiB compression window so identical best-weight snapshots
can compress together while remaining separate, ordinary files in the archive.
The restore helper explicitly allows that bounded decompression window. Archives
remain self-contained; they do not require another checkpoint as a compression
dictionary. Use the current restore helper for these archives.
