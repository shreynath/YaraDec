# 67M v0.9.3 development continuation

This run continues the local random-initialized lineage from v0.9.2 epoch 9,
including its optimizer. It has 66,549,760 parameters and no pretrained weights.
It is research work toward semantic YARA recovery, not a deployment release.

The restored seed-6904 corpus is reused. A separate, reusable operand supplement
contains 579 project-generated rules compiled with YARA 4.5.8. Its 226 evidence
shapes expand training coverage from 120 to 303 distinct model inputs. All 579
rules passed deterministic recovery and sampled behavior checks. The original
615 validation and 615 test rows were not moved or edited. Supplements cannot
repeat their canonical conditions. Because failures from these sets had already
been inspected, subsequent results are development adaptation, not independent
generalization evidence. Identical evidence shapes across splits are explicitly
counted in `coverage.json`; different rule identifiers do not establish semantic
independence.

The initial probe reproduced three rejected conditions: numeric operand reuse,
right-shift result reuse, and a loop whose limit was confused with literal one.
It passed 8/11 cases. No invalid proposal was accepted in this probe.

Epochs 10–12 used a learning rate of 1e-7 with the same model size. Epoch 12
reached 597/615 greedy validation exact matches, compared with 596/615 at epoch
9. Validation loss decreased from 0.005686 to 0.004398. Neither token loss nor
greedy accuracy is a deployment gate. The full bounded-beam audit and a new,
separate composition challenge are needed to interpret this result.

The composition challenge is project-authored and excluded from training. Even
passing it would not establish real-user readiness, unsupported-construct
recovery, arbitrary multi-rule support, or incremental recovery beyond the
deterministic decompiler. Those deployment requirements remain open.

Run metadata records the parent checkpoint and file hashes. Audits write a
per-case journal before their final report, and partial probes have a separate
schema that cannot qualify an exported bundle. Empty evaluation metrics are
rejected by the exporter and runtime loader.

Training outputs and corpora are backed up as verified GitHub release assets;
small reports are also kept here for review. Only completed artifacts may be
pruned, after matching remote size and SHA-256. The original corpus and parent
checkpoint remain available in the 2026-12-27 backup release.
