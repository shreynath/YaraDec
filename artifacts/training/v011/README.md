# Compact target experiment v0.11

This experiment continues the project's local random-initialized lineage from
v0.10 epoch 15. It uses no pretrained weights or tokenizer. The architecture
remains at 66,549,760 parameters while testing a shorter output representation.

V0.10 recovered 10/24 inspected development compositions, up from 0/24. However,
its structural validation and test each recovered only 1/96, and unchanged
regression recovery declined to 607/615 validation and 610/615 test. Repeated
operator fragments and incorrect compositions remain deployment blockers.

The target codec combines function names, operators and operand slots into
project-defined tokens. It retains ASCII fallback and the existing control IDs.
All 5,177 primary and replay records round-trip exactly. Average target length
falls from 35.28 bytes to 11.27 tokens; the maximum falls from 86 to 28.
`target-codec-preflight.json` records the full vocabulary and its digest.

The tied embedding's previously unused high-ASCII rows are initialized from
the same checkpoint's constituent ASCII embeddings, preserving their mean norm.
ASCII input rows and PAD/BOS/EOS remain unchanged. Optimizer state is explicitly
reset because the output representation changed. Epochs 16–18 use learning rate
1e-5, a 64-token output limit, and a 256-byte decoded-condition limit. This is
a combined adaptation experiment, not an isolated causal comparison of codecs.

The existing archived corpus is reused without regeneration or split changes.
After inspecting v0.10 results, these structural partitions are development
benchmarks; they cannot establish untouched external generalization. No target
source enters model inference. Every accepted proposal still needs deterministic
compilation and condition-bytecode identity verification. The bounded cycle
evaluates structural recovery, the 24-case probe, and all 1,230 regression cases,
then backs up the completed run with remote size/digest checks before pruning.
No result automatically qualifies or deploys the model.
