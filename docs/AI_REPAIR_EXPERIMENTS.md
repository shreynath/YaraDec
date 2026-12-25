# Constrained AI repair experiments

The original nine-case whole-condition experiment remains a legacy ablation;
it is not the repair interface. The trusted design now accepts only a typed IR
subtree patch tied to one unresolved location. Its schema fixes the operation,
target ID, allowed node kinds, symbols, constants, and operators. Validation
rejects unknown node types, missing symbols, changed protected facts, type-shape
violations, and patches without a deterministic splice context.

Before compiled-pattern decoding, the 100-case external unresolved benchmark
was labeled entirely class C. `repair-evaluate` rejected all 100 before model
invocation:

- model invocations: 0;
- accepted improvements: 0;
- harmful changes: 0;
- provisional changes: 0;
- training performed: false.

Calling a model here would generate unverifiable source rather than repair a
preserved IR subtree. The result is recorded in
`build/external/evaluation/repair-report-llama3.2-3b.json`.

After the compiled-pattern milestone, the regenerated benchmark contains one
class-A case, 83 class-B pattern-graph cases, and 16 class-C information-loss
cases. No post-pattern model repair was attempted: the current typed repair
schema patches condition IR, not pattern VM graphs, and therefore has no
verified pattern splice point or equivalence gate. Ranking those cases with a
model would not constitute accepted recovery.

Installed models are `llama3.2:3b` (digest `a80c4f17…`, 3.2B Q4_K_M) and
`qwen3:30b` (18 GB). The latter is explicitly excluded as a small-model
baseline on the 24 GiB host. No `qwen3:4b`, `qwen2.5-coder:3b`, or
`qwen2.5-coder:7b` model is installed, and none was downloaded without user
approval. Consequently there is no defensible cross-model repair comparison in
this phase.

Fine-tuning is not warranted: the supported deterministic subset is exact, and
the newly exposed class-B work first requires deterministic graph recovery and
a verifiable pattern-level target representation.

Phase 7 resolved the deterministic exact-recompile defect and classified the
six zero-rule arenas as validated empty artifacts without invoking Ollama. The
14 remaining files are base64-related ambiguities. None offers both a
substantial uniquely labeled graph hole and an independent verifier preserving
all YARA match observables. Exact base64 collision witnesses further show that
different plaintext/alphabet sources can share compiled evidence. Model
invocations and training remain zero for this phase.
