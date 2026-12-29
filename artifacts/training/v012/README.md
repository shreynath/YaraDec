# Semantic-choice training v0.12

Completed result: selected epoch 21 recovered 22/96 structural validation,
19/96 structural test (41/192 combined), 15/24 inspected composition probes,
and 614/615 plus 615/615 regression cases (1,229/1,230). Compared with v0.11,
these improve from 29/192, 6/24, and 1,195/1,230 respectively. One filesize
interval regression and substantial composition failures remain. All five
checkpoints and the run-root archive were verified on GitHub and pruned locally.
Full reports are in `../YaraDec-Condition-67M-v0.12/`.

This continues v0.11 epoch 17, selected by structural validation, with its
weights and optimizer state. The output codec, input evidence, data partitions,
and 66,549,760-parameter architecture remain unchanged. No pretrained material
or newly generated corpus is introduced.

The previous run's beam-8 results were 29/192 structural cases, 6/24 inspected
composition probes, and 1,195/1,230 regression cases. These remain development
benchmarks, not untouched deployment qualification. Both v0.10 and v0.11 were
fully archived to GitHub and locally pruned before this continuation.

A teacher-forced diagnostic sampled up to 16 training rows per family and all
96 validation rows (953 examples total; no test rows). With correct preceding
tokens supplied, validation comparison accuracy was 89/179, read-function
accuracy 66/146, operand-slot accuracy 337/394, and other-token accuracy 761/771.
Training read-function accuracy was also incomplete, 519/656. The most common
confusion was uint8 versus uint16. These diagnostic scores expose semantic
underfitting; they are not source-hidden recovery scores or evidence of readiness.

The next bounded cycle requests epochs 18–22 on this branch of the lineage:
learning rate 2e-5 initially, reduced to 1e-5 at epoch 21. Frequency-derived loss
weights receive multipliers of 3 for read functions and comparisons, and 2 for
arithmetic and operand slots, before the existing cap and occurrence-mean
normalization. Counts come only from training rows. Replay sampling is tripled
for bitwise_or, filesize_or_uint, integer_range_iteration, multiplication,
shift_left, shift_right, and filesize_interval. Composition sampling remains
doubled. No held-out examples are moved into training.

The finite runner selects by validation generation, then performs source-hidden
beam verification on the structural partitions, inspected composition probe,
and unchanged regression set. It archives all completed checkpoints and reports
and verifies remote size/SHA-256 before deleting their local copies. Failed
recovery scores remain recorded and never trigger deployment promotion.

Only epoch 17's checkpoint archive was restored. Its weights were matched to
the checked-in audit and its run metadata copied from the checked-in report,
avoiding download of the redundant best-weight snapshots in the run-root archive.
