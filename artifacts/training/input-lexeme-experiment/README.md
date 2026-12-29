# Optional compiler-evidence token experiment

This is an opt-in input representation for a future training experiment, not a
trained model or a deployment improvement claim. Existing byte-input runs retain
their original behavior, including the active v0.13 run.

The codec replaces 30 compiler opcode spellings and 60 operand-slot spellings
with project-defined tokens. An opcode uses the same embedding ID as its target
lexeme: for example, OP_UINT8 aligns with uint8, and OP_INT_EQ with equality.
ASCII fallback preserves all other text, including instruction offsets, control
instructions, jumps, slot-identity markers, and literal-one evidence. This does
not render a source condition or change any compiler fact.

All 5,177 current primary and replay examples round-trip byte-for-byte. Mean
input length decreases from 321.63 bytes to 274.22 tokens, and maximum length
from 874 to 801. `preflight.json` includes the exact table and digest. Recovery
benefit is unmeasured; the intended test is whether whole semantic tokens help
the model distinguish read widths and operators in unfamiliar compositions.

Configuration uses `input_tokenization: yara-evidence-lexemes-v1` together with
the existing YARA target lexemes. Migration requires explicit `--retokenize-input`
and `--resume-weights-only`; it reuses the existing learned target embeddings and
resets optimizer state. No new pretrained component, embedding row, or corpus
is introduced. Input and target codec identities are recorded in run/bundle
metadata. Training, replay, and inference share the input encoder. Ordinary
continuation rejects an implicit input-format change; capacity growth requires
unchanged input and target codecs.

These changes prepare a measurable experiment. A later run must pass the same
source-hidden recovery and regression audits, with unchanged deterministic
candidate verification, before any functional improvement can be claimed.
