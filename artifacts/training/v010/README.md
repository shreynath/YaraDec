# Composition training v0.10

Completed result: beam-8 verified recovery was 1/96 structural validation and
1/96 structural test, 10/24 inspected development compositions (previously 0/24),
and 607/615 plus 610/615 unchanged regression cases (previously 614/615 each).
This is useful development progress but a regression on older cases and far
short of deployment readiness. Full source-hidden reports and per-case journals
are in `../YaraDec-Condition-67M-v0.10/`. The structural partitions are now
inspected development benchmarks for subsequent experiments.

This continues the random-initialized 66,549,760-parameter local lineage from
v0.9.3 epoch 12. No pretrained weights or tokenizer are introduced. The preceding
run passed 614/615 validation and 614/615 test examples within its synthetic
families, but 0/24 inspected composition probes. It was not deployment-qualified.

The reusable composition curriculum contains 1,536 training, 96 validation and
96 test examples across 13 families. Canonical structures erase numeric values
while retaining operators, read types, nesting and boolean forms. They are
partitioned before model evaluation. The primary splits have zero canonical
structure overlap and zero model-input evidence overlap. Evaluation evidence and
structures already present in training replay are excluded. Exact conditions
from the inspected 24-case development probe are also excluded from training;
their structures are deliberately trained, so that probe is development evidence.

Training includes 2,870 previously used training rows and the 579-example operand
supplement as regression replay, without copying their compiled files. The new
composition examples receive twice the sampling weight of replay examples.
The first bounded cycle requests epochs 13–15 at learning rate 2e-6. Model size
is unchanged while this missing curriculum is addressed.

All 1,728 new examples passed deterministic recovery and sampled behavioral
agreement checks with pinned YARA 4.5.8 compilation. These checks validate the
data, not the model. The new model must be evaluated on the disjoint structural
partitions, the inspected 24-case probe, and the unchanged 1,230-case regression
set. Passing these would still not prove external-user or deployment readiness.

`coverage.json` and `curriculum-fingerprint.json` record the frozen corpus before
training. Generated source and compiled artifacts are backed up as a single
reusable corpus. Completed checkpoints, optimizer states and reports are uploaded
and hash-verified before local deletion. Failed evaluations are retained as
research evidence and never cause automatic deployment promotion.

An interim epoch-13 probe was interrupted after it overlapped training and system
swap usage rose sharply. Stopping that probe restored free disk space and training
continued. Its partial journal is not a completed evaluation. Future trainer and
auditor invocations share an exclusive MLX process lock; they also configure a
6-GiB MLX memory guideline and a 512-MiB free-cache limit. The memory guideline is
not an OS-enforced cap. The cycle runner performs its audits sequentially after
training exits. See `resource-incident.json` for the observed measurements.
