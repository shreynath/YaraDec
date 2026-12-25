# Consolidated research summary — 2026-11-15

## What is deterministically recoverable?

The verified subset includes literal strings and modifiers, a restricted
compiled hex/regex graph subset (including literal chains, nested alternation,
structured bounded/nested repetition, and forward/backward verification), XOR
range inversion, scalar and boolean
expressions, integer reads, string presence/count/offset/length operations,
quantified sets, rule references, nested canonical loops, array/dictionary
iteration, indexed objects, module fields, and compiler-preserved module calls.
All exact fixtures recover, and 1,230 independently authored compatible
files have exact-recompiled normalized condition-instruction, typed-IR, and
pattern identity. Phase 8 adds a bounded base64 inverse and exact-version native
runtime oracle: all 1,244 rule-containing compatible files, all 28,458 rule
instances, and all 18,091 unique repository/identifier pairs are now recovered.

## What is irreversibly lost?

Compilation is many-to-one. Comments, formatting, source aliases, original loop
variable names, and equivalent source spellings are lost. More importantly,
compiled regex automata do not retain arbitrary original spelling. XOR records
omit an explicit range field, but their retained plaintext and complete atom
evidence support a constrained range inverse. Base64 records omit both
plaintext and custom alphabet. Exact collision witnesses show different
plaintext/alphabet source pairs with identical compiled evidence and matching
semantics. Predicting one plausible original is therefore not source recovery.

## What remains unsupported?

The former external boundary was 14 base64/base64wide files. Phase 8 recovered
all 48 transformed patterns as standard-alphabet canonical equivalents within a
bounded model and accepted all 14 files after exact structural and runtime
gates. This does not imply original-source uniqueness: controlled custom-
alphabet collisions remain. The six zero-rule arenas remain separately typed
empty compiled artifacts.
Noncanonical popping-branch merges, uncommon aggregate string-set opcodes,
string coercions, disabled rule states, and arbitrary namespace placement also
remain unverified or unrepresentable. See `FAILURE_TAXONOMY.md` and the
machine-readable coverage matrix.

## Does a local LLM improve unresolved reconstruction?

No verified improvement was demonstrated or required. The legacy nine-case experiment had
0/9 compilable instruction-only and IR-only outputs from `llama3.2:3b`; its
hybrid 9/9 result merely copied already-correct deterministic output. In the
pre-pattern 100-case unresolved benchmark, the typed-IR gate rejected all
before inference. Phase 8 resolves the remaining rule-containing corpus with a
deterministic bounded solver and exact gates. No new model proposal was
requested or accepted.

## Which model and representation perform best?

No model representation beats deterministic recovery. The only verified model
condition was the legacy hybrid representation on already-solved cases, at
roughly 599 ms mean latency versus 1.75 ms for the earlier deterministic
sample. No cross-small-model claim is possible because the requested Qwen small
models are not installed and were not downloaded without approval.

## Is parameter-efficient fine-tuning warranted?

No. The pinned compatible corpus is deterministically recovered at the
rule-containing-file level, while demonstrated source collisions still lack a
unique training target. Fine-tuning becomes scientifically justified only after
a substantial, typed, independently verifiable unresolved task exists and
untuned baselines demonstrate a measurable gap.

No training or fine-tuning was performed.

Phase 19.1 applied the exact 4.5.2 compiler to the rendered Mailstrix source.
All 16,093 rules compiled. The remaining differences are two `OP_HALT`
mismatches and regex flags on ten rules. Those differences are preserved
compiler evidence. No successor model was trained. The bundle is not fully
accepted. See `docs/PHASE19_1_MAILSTRIX_EXECUTION.md`.
