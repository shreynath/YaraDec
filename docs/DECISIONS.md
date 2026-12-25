# Architecture decisions

## Pin one format

Target YARA 4.5.8, arena version 21, 12 buffers, 64-bit little-endian. Reject
other layouts rather than guessing structure offsets.

## Recover semantics, not original spelling

Emit one canonical source form because compilation is many-to-one.

## Deterministic path first

Static analysis owns recovered constants, identifiers, references, and
operations. Model output is optional candidate text and cannot bypass
compilation or behavioral checks.

## Fail closed on unsupported instructions

Unknown opcode lengths and unimplemented stack effects stop recovery for the
rule. Continuing at a guessed boundary could silently change detection logic.

## Exact compiler in Docker

The host does not receive system-wide YARA packages. A pinned Ubuntu build
provides exact 4.5.8 artifacts, while `yara-python` supports fast local tests.

## Group splits by expression structure

All variants of one grammar structure belong to exactly one train, validation,
or test split. This makes validation/test structural holdouts and prevents
constant-only variants from leaking across splits.

## Training stays disabled

The repository exports MLX-LM chat JSONL and includes a future LoRA
configuration, but `train` is false. Fine-tuning is not justified for constructs
the deterministic system already reconstructs perfectly.

## External source is never a recovery hint

Pinned source repositories are inputs to exact compilation and post-hoc feature
labels only. Recovery receives compiled bytes. Reports retain incompatible and
unresolved cases instead of filtering them from the denominator.

## Separate raw and normalized compiled identity

Moving `import` declarations to a canonical header changes global code offsets
without changing rule conditions. Report raw code-section identity separately;
verified normalized identity requires both per-rule instruction equality and
typed-IR equality.

Pattern recovery extends this gate: verified files must also preserve canonical
string-pattern records after exact recompilation. Condition identity alone is
insufficient because the same condition can reference changed pattern data.

## Decode both sides of an AC atom

An AC atom may sit inside a pattern. Recovery joins a verified linear backward
prefix (in reverse instruction order) with its forward suffix. Backward control
flow is rejected until a graph-aware proof is implemented.

## Refuse AI work without a verifiable splice point

Information-loss cases are rejected before inference. A model may propose only
an allowed typed subtree at a deterministic hole, with protected symbols,
constants, operators, compilation, and semantic checks remaining mandatory.
