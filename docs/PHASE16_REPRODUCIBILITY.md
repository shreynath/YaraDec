# Phase 16 reproducibility

## Frozen boundaries

`build/phase16/baseline-freeze.json` records the pre-change product source hash
`07d63fb48fd75410b06971ccffd6988f0bc294a0bc5697e6ae4fdb62191b9d93`
and the preserved Phase 15 evidence hash
`1ad31c9e954452ff4fa98e1dbd410d0fd97a2f73f46de1d1c4e401c0cbcf1227`.
Do not regenerate historical Phase 8–15 results. The public first pass is
read-only and must remain separate from any later compatibility experiment.

## Public acquisition

Run `scripts/phase16_acquire_public.py` to repeat bounded first-party downloads.
Because Mailstrix is rolling, a later run may acquire different bytes and must
create a new inventory rather than overwrite the frozen first pass. The script
uses timeouts, retry and size limits, safe ZIP inspection, publisher hashes,
content addressing, and no package execution.

## Dataset and training

1. Use Python 3.13 and create an isolated environment.
2. Install `mlx-lm[train]==0.32.2`, the editable project, and
   `yara-python==4.5.4`. The exact installed set is frozen in
   `build/phase16/mlx-environment-freeze.txt`.
3. Place the pinned MLX base at
   `build/phase16/model/base/Qwen2.5-Coder-1.5B-Instruct-4bit` and verify
   revision `b3252a2f97102b1fb1571fec2c9b27219a8536be` and weight SHA-256
   `daeab4764fb420d161721791cf2e509e2de81a7af4223646e7bed2bf82c57b58`.
4. Run `scripts/phase16_model_dataset.py` and compare its manifest hashes.
5. Smoke train and reload before the bounded full run.
6. Run MLX-LM LoRA with `configs/phase16_yaradec_ir_lora.yaml`.
7. Evaluate with `scripts/phase16_model_eval.py`. Keep the base, selected, and
   final checkpoint reports separate.

The selected step-100 adapter SHA-256 is
`8a23a2d066eeaa3f5e292f9a5f7508b6af0459030855c7fce3d574d26fbe244d`.
Set `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1` for cold local inference.

## Controlled complete workflow

Run `scripts/phase16_hybrid_workflow.py`. It intentionally uses the trusted
Class C `Synthetic_000999.yarc`, because no acquired public artifact reached
semantic recovery. It produces source and a machine-readable report under
`build/phase16/hybrid-workflow/`. The exact YARA 4.5.8 comparison uses ordinary
local Docker for this benign fixture and is not fresh gVisor evidence.

## Verification

Run Pytest, Ruff, Mypy, the exact-runtime tests, the production service smoke,
dependency audits, and the package script. The final Phase 16 report records
the exact commands and outcomes. A model result is accepted only when the task
workflow's independent compiler/grounding gate accepts it; generic generation
always remains unaccepted.

Phase 19's compiler image, hash method, and blocked Mailstrix stages are in
`docs/PHASE19_EXACT_VALIDATION.md`. The Phase 18 implementation hash cited
there was recomputed and matched before those edits.

