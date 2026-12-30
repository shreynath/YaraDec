# Regression-preserving input adaptation v0.15

Completed: selected epoch 32 recovered 42/96 structural validation and 29/96
test (71/192), all 24/24 inspected composition probes, and 1,230/1,230 older
regressions. The targeted modulo-reuse, two-read-addition, and arithmetic-chain
probe failures are fixed on these benchmarks. However, 11 structural successes
from v0.13 were lost (six validation and five test), so promotion was rejected.
v0.13 remains trusted. Early stopping ended training after epoch 32 because
validation loss had not improved for three epochs, even as verified validation
coverage improved. All four checkpoints and the run root were remotely verified,
locally pruned, and published with review reports and the case comparison.

This research continuation starts from experimental v0.14 epoch 28 with its
optimizer, while v0.13 epoch 24 remains the trusted baseline. v0.14 fixed all six
previously failing inspected composition cases but lost four others and five
older regressions. It is not a replacement for v0.13 and is not deployment-ready.

Existing training replay increases for integer-modulo reuse (1 to 6), two-read
arithmetic (3 to 5), arithmetic chains (2 to 4), read comparisons (2 to 3), and
string-numeric compositions (2 to 3). These address the newly observed losses.
All other replay, including the earlier interval-regression protection, remains.
The same 5,177 examples and partitions are reused, with 4,985 training rows and
10,140 training draws per epoch. No held-out row or new corpus is introduced.
There are no conflicting target templates among identical training inputs.

The bounded continuation requests epochs 29–33, learning rate 1e-5 reduced to
5e-6 at epoch 31. Architecture and both token codecs remain unchanged at
66,549,760 parameters. Growth is deferred while repairing measured regressions.
Pretrained weights and tokenizers remain absent.

Checkpoint selection now checks individual validation cases as well as totals.
A preferred checkpoint must recover all 615 old validation cases and retain all
37 structural validation successes from v0.13. If none passes, a candidate is
still audited and archived for research, with failed preservation explicitly
recorded. Neither test split nor the inspected composition probe selects the
checkpoint. After selection, complete audits and the case-by-case comparison
run synchronously before backup. No candidate replaces the trusted baseline
automatically; research promotion requires no lost success across all three
scopes and at least one new structural/composition recovery.

Training can consume the already-local completed parent while its independent
archive upload proceeds; all model and optimizer tensors are loaded before the
first training step. This avoids another restore or retained parent copy. The
exclusive model-job lock prevents overlapping training/inference. The finalizer
waits for the existing backup cycle lock before audits and archive writes.
Completed checkpoint assets are verified remotely before local removal. Review
reports, provenance, comparison, and archive receipts are pushed to GitHub.
