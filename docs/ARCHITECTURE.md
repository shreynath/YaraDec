# Architecture

The deterministic data flow is:

1. `binary.parser` validates the arena header, buffer table, section bounds,
   relocation sites, and relocated targets.
2. `binary.structures` resolves records into rules, metadata, strings,
   namespaces, and externals. It delegates compiled pattern programs to
   `patterns.decoder` and collapses verified literal chain fragments.
3. `disassembler.decoder` uses a table derived from YARA 4.5.8 `exec.h` and
   operand consumption verified in `exec.c`.
4. `analysis.control_flow` finds basic blocks and successors.
5. `analysis.symbolic` executes the supported linear stack semantics and
   produces typed expression nodes.
6. `reconstruction.source` prints a canonical, precedence-aware source form.
7. `verification.compare` generates literal, pattern, and predicate-directed
   samples, recompiles recovered source, and compares match sets
   on generated samples. This is empirical evidence, not formal equivalence.
8. `verification.exact_runtime` invokes the native version-attested 4.5.8
   scanner. It never substitutes the host 4.5.4 runtime.
9. `evaluation.base64_inverse` solves bounded retained-sextet constraints;
   `patterns.base64` extracts complete verifier paths and permits a source
   candidate only after a unique canonical hypothesis is found.

Canonical `for` loops are recovered as a structured IR node only after the
analyzer verifies the exact memory-counter, iterator, popping-branch,
back-edge, and cleanup scaffold emitted by 4.5.8. Integer ranges and
enumerations, text enumerations, and string sets are supported. Arbitrary
merges are rejected. Nested loops recursively bind verified frame slots.
Array/dictionary iterators and lookups use typed object-expression IR; module
calls retain the compiler-stored argument signature and object path.

Unsupported data never passes silently through the source generator. A rule
outcome carries a reason, and partial recovery returns a nonzero CLI status.

Ollama is optional and is not on the trusted deterministic path. The first
experiment sends recovered IR and canonical condition text only to the
loopback API, constrains the response with a JSON schema, and accepts a
candidate only when it compiles to byte-identical condition code. This cannot
repair unsupported IR yet.

The research data path is `seeded grammar -> exact containerized yarac ->
parse/disassemble/IR -> deterministic recovery -> differential validation ->
structure-grouped JSONL and MLX chat export`. Full records retain compiler and
binary hashes, instructions, IR, validation, runtime, and recovery status.
Phase 8 exact-runtime records separately retain engine identity, settings,
complete rule/string occurrences, warnings, errors, and public-view
fingerprints for comparison with yara-python.

The external path is `pinned licensed checkout -> exact 4.5.8 per-file compile
manifest -> compiled-only recovery -> exact recompile -> normalized per-rule
instruction, typed IR, and canonical pattern comparison -> pattern/predicate-
directed differential validation`. Original source is visible only to compilation and post-hoc
construct labeling, never to reconstruction.

The repair boundary is a JSON-schema typed subtree patch. A model cannot edit
whole source, tests, or protected symbols/constants/operators. No proposal is
invoked unless the deterministic analyzer exposes a verifiable splice point.
