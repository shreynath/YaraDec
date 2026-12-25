# Failure taxonomy

## Case classes

- **A — missing deterministic implementation:** compiled semantics appear
  preserved, but no verified symbolic rule exists yet.
- **B — potentially recoverable structured graph:** retained graph state is
  promising, but a safe reduction or representation is not proven.
- **C — proven information loss:** a controlled collision shows distinct
  semantics with identical complete relevant compiled state.
- **D — unsupported representation or investigation:** distinguishing state
  may survive, but a sound inverse or representation is unproven.
- **E — implementation or acceptance-gate defect:** safe decoding or faithful
  source emission fails despite apparently recoverable compiled semantics.

The Phase 6 exhaustive inventory covers all 21 non-verified compatible files
and counts each file once per feature. Fourteen carry class B and D base64 graph
blockers, six carry class D empty/unrepresentable arenas, and one carries a
class E exact-recompile defect. Classes overlap within a file. Base64 now has
concrete source-level collision witnesses, but they are semantically equivalent;
this proves original-source non-uniqueness without proving semantic information
loss, so the cases remain class D rather than class C.

Phase 7 supersedes that active inventory: the class E overload defect is fixed,
and the six zero-rule units are validated `EmptyCompiledArtifact` inputs rather
than failures. The current unresolved set is 14 files, all carrying class B/D
base64 evidence. The machine inventory reports the six empty units separately.

## Highest-priority unsupported families

Ranks use external file prevalence first and implementation/information-loss
risk second. Zero-observation items are retained because they are decoded VM
paths that need explicit negative coverage.

1. Base64/base64wide transformations — involved in 14 remaining files;
   distinct plaintext/alphabet sources can produce the same compiled evidence.
2. Branch/backward graphs in base64 verifiers — all 14 base64 files expose
   generated verifier graphs, but graph decoding does not recover the discarded
   plaintext or alphabet.
3. Condition-level `matches` expressions — 24 files mention the operator;
   regex source recovery is information-limited.
4. Nonliteral or multi-graph chain fragments — literal fragments with retained
   gap bounds are supported; more complex chained regex graphs remain rejected.
5. Arbitrary popping-branch merges — not observed in this corpus outside
   compiler loop scaffolds; high control-flow complexity.
6. `of ... at` and `of ... in` aggregate forms — decoded VM paths lack verified
   reconstruction and external execution evidence.
7. String-to-boolean and uncommon undefined coercions — decoded but not
   independently observed or proven.
8. Disabled/unrepresentable compiled rule states and arbitrary namespace
    placement — low observed prevalence but cannot be reproduced by ordinary
    emitted source.

Prevalence counts come from post-hoc source classification and are not fed into
the decompiler. They can overcount words in comments or metadata, so compiled
string-record failure counts remain the authoritative unresolved measure.
