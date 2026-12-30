# Composition replay and verified checkpoint selection v0.13

Completed: verified selection chose epoch 24. It recovered 37/96 structural
validation and 26/96 structural test (63/192 total), 18/24 inspected composition
probes, and 615/615 plus 615/615 older regression cases (1,230/1,230). The interval
regression is fixed on this benchmark. Epoch 25 reached 38 structural validation
recoveries but regressed to 612 older-validation recoveries, so selection rejected
it. Six archives were remotely size/digest verified and locally pruned. Full
selection and final reports are in `../YaraDec-Condition-67M-v0.13/`.

This continues v0.12 epoch 21 with its weights and optimizer. The local
random-initialized lineage remains 66,549,760 parameters, with no pretrained
weights or tokenizer. The existing archived corpora and data partitions are
reused. No new corpus or evaluation row is added to training.

The parent recovered 41/192 structural development cases, 15/24 inspected
composition probes, and 1,229/1,230 older regression cases. These are development
benchmarks, not untouched external qualification. The remaining older failure is
`filesize >= 1 and filesize < 45`. Existing training example Scratch_002215 has
the same normalized model input with target `filesize >= 1 and filesize < 129`.
Its replay increases from 3 to 32 draws per epoch. Operand values remain supplied
from compiled input at inference; the held-out condition is not added to training.
`interval-coverage.json` records matching evidence digests.

Eight failing composition families increase from two to three draws per example:
mask_read_boolean, shift_read_boolean, negated_boolean, range_arithmetic,
range_comparison, nested_boolean, size_arithmetic_boolean, and two_reads_arithmetic.
Existing semantic loss weighting and older-family replay remain in effect.
The bounded cycle requests five additional epochs (22–26), learning rate 1e-5,
and 8,930 training draws per epoch. Model growth is deferred while this measured
coverage and optimization problem is addressed.

Checkpoint selection now measures the intended bounded beam-8 verified recovery
on validation only for every saved candidate. It targets 615/615 older validation
recoveries. Among candidates meeting that target, the selector maximizes structural
validation recovery; if none meets it, it prioritizes older validation recovery,
then structural recovery. The report explicitly records whether the target was
met. Test splits and the composition probe are excluded from checkpoint selection.
After selection, the runner performs the complete structural, probe, and regression
audits. Successful synthetic scores still do not automatically qualify deployment.

The validation-only audit path reproduced the parent's 22/96 structural and
614/615 older-validation scores, without evaluating either test split. The tests
also exercise selection where the best greedy candidate regresses older cases.
All selection reports and case journals are retained in the archived run and
copied to the review directory, alongside final audits and provenance.

Only the required parent checkpoint and checked-in run metadata were restored.
The earlier restored v0.11 parent was removed after its original backup and
child-provenance hashes were verified. Completed new checkpoints and reports will
be archived, remotely size/SHA-256 verified, then pruned locally by the cycle.
Network or verification failures retain the local files.
