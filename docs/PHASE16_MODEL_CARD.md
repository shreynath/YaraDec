# YaraDec-IR-1.5B-v0.1 model card

## Summary

YaraDec-IR-1.5B-v0.1 is a locally trained LoRA adapter for three bounded,
compiler-guided tasks: canonical condition rendering (A), localized typed
repair (B), and grounded explanation (C). It is not a foundation model, a
binary parser, or an authoritative semantic verifier. The deterministic
YaraDec parser and exact YARA compiler remain authoritative.

The adapter was trained from
`mlx-community/Qwen2.5-Coder-1.5B-Instruct-4bit`, pinned to revision
`b3252a2f97102b1fb1571fec2c9b27219a8536be`. The base and adapter are
Apache-2.0 licensed. The local base weight SHA-256 is
`daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58`;
the selected adapter SHA-256 is
`8a23a2d066eeaa3f5e292f9a5f7508b6af0459030855c7fce3d574d26fbe244d`.

## Training data

The dataset contains 3,000 supervised examples derived from 1,000
project-generated Class C rules compiled and behaviorally checked with YARA
4.5.8. Each rule yields one example per deployed task. The split is 2,100
train, 450 validation, and 450 test examples, grouped by 20 semantic
structures. Exact compiled-hash and semantic-structure leakage are both zero.
An additional 1,000 disassembly-to-IR Task D examples are experimental and were
not used for this adapter. No APKiD, Mailstrix, customer, production, or other
public-artifact content was used.

Task B is a controlled synthetic repair set with 10% negative/abstention
examples. It does not establish performance on naturally occurring decompiler
failures. Task C summaries are controlled descriptions of the same 20
structures and therefore measure schema/grounding behavior more than open-ended
analytical quality.

## Training

Training ran locally on an Apple M4 Pro with 24 GiB unified memory using
MLX-LM 0.32.2, MLX 0.32.5, a four-bit base, LoRA rank 8 over eight layers,
batch size 1, gradient accumulation 4, sequence length 512, learning rate
`1e-4`, and seed 458. The complete 400-iteration run took 120.86 seconds,
trained 2.638 million of 1.544 billion parameters (0.171%), reached a measured
peak memory footprint of 2.779 GB, and recorded zero swaps.

Validation loss improved from 3.188 at step 1 to its measured minimum of 0.701
at step 50 and then worsened. Because checkpoints were saved every 100 steps,
the selected deployable checkpoint is step 100 rather than the final step 400.
This is a limitation in checkpoint cadence; it is not described as the
loss-minimizing checkpoint.

## Evaluation

The untuned base produced 0/30 schema-valid or accepted outputs on the initial
balanced benchmark. The selected adapter's expanded held-out evaluation used
150 examples, 50 per task:

- Overall: 148/150 schema-valid, 83/150 accepted, 33/98 compiler-checked
  candidates condition-bytecode identical, mean generation time 0.438 seconds.
- Task A: 48/50 schema-valid, 0/50 accepted, 0/48 compiler-identical.
- Task B: 50/50 schema-valid, 33/50 accepted and compiler-identical.
- Task C: 50/50 schema-valid and grounded under the implemented condition and
  no-attribution gate.

The complete 450-example test loss was 3.118 (perplexity 22.595). On the new
held-out `Synthetic_000999` repair example, the untuned model produced invalid
output while the adapter proposed the exact localized operator and passed the
condition-bytecode identity gate. A separate explanation preserved the
condition and emitted no threat attribution.

## Intended use

Use the adapter locally to propose a bounded repair or a grounded explanation
after deterministic parsing. Treat all generated content as a hypothesis until
the relevant schema, compiler, structural, graph, and runtime gates accept it.
Generic `model generate` output is never auto-accepted.

The adapter must not receive arbitrary binary bytes, unbounded prompts,
secrets, customer submissions without permission, or evidence from the
production object store. It must not be used to infer malware-family or threat
attribution.

## Phase 17 note

No successor adapter was trained. Checkpoint selection for this card remains
step 100. Validation loss was lower at the unsaved step 50 (0.701) than at
step 100 (0.850), and the step-100 versus step-400 comparison used the held-out
test set. That split is contaminated for further model selection. On the same
50 Task A examples, two outputs sat at the 160-token cap, 30 failed to compile,
and 18 compiled to a different condition. The deterministic printer reproduced
all 50 targets from the typed IR. That is not a new model score. Full-condition
rendering stays with the printer when the IR is complete. This adapter remains
the optional repair and explanation model.

## Phase 18 note

No successor adapter was trained. The Mailstrix render failures were a
pattern-program entry error and a deterministic brace guard, both fixed
without the model. Task A stays a comparison benchmark against the printer.

## Phase 19 note

No successor adapter was trained. Exact compilation of the Mailstrix bundle
did not run, so there is no compiler-confirmed reconstruction hole for a new
adapter. The Phase 16 weights remain the optional repair and explanation model.

## Phase 20

No successor was trained. The Mailstrix structural audit and the nine-sample
scan used the deterministic comparator and exact YARA 4.5.2. The model was
not required for that recovery or that comparison.

## Known limitations

- It did not recover any unseen complete condition in the 50-example Task A
  track and adds zero complete recovered binaries to Phase 16.
- Repair evidence is synthetic and narrow; 17/50 Task B examples failed the
  acceptance gate.
- Explanation acceptance checks grounding fields, not factual completeness or
  human preference.
- The evaluation does not establish pattern, module, source-family, or
  real-public-artifact generalization.
- The optional MLX path is supported on the tested macOS host only. Core
  deterministic commands work without MLX.
- Finite behavioral tests and compiled-code identity are not a proof of
  universal whole-scanner equivalence.

## Loading

Use the isolated `.venv-phase16-mlx` environment and local paths only:

```text
yaradec model inspect --model-path build/phase16/model/base/Qwen2.5-Coder-1.5B-Instruct-4bit --adapter-path build/phase16/model/YaraDec-IR-1.5B-v0.1/selected
yaradec model generate INPUT.json --model-path ... --adapter-path ...
yaradec model explain RECOVERED.yar --model-path ... --adapter-path ...
```

Inference forces Hugging Face and Transformers offline modes, temperature 0,
bounded messages, a 128 KiB prompt ceiling, at most 512 output tokens, a wall
timeout, and an MLX memory limit.

