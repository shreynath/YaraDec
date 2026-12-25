# Limitations

- Only arena version 21 with 12 compiler buffers, little-endian encoding, and
  the verified 64-bit structure layout is accepted.
- Comments, whitespace, literal units, and source choices that compile to the
  same representation cannot be recovered.
- Regex and hex recovery is intentionally restricted to verified canonical
  bytecode shapes. Structured non-crossing bounded repetition and XOR ranges
  are supported. Base64 inversion is restricted to complete literal verifier
  paths, bounded plaintext length, one explicit source mode per subproblem, and
  explicit finite alphabet candidates. General symbolic custom-alphabet
  recovery, irreducible/crossing graphs, arbitrary popping-branch merges, and
  several uncommon coercion/aggregate operations are rejected.
- Loop recovery recognizes an exact compiler-emitted scaffold. Hand-crafted
  bytecode with merely similar opcodes is not accepted.
- Behavioral agreement is measured on a finite corpus and is never reported as
  a proof of equivalence.
- Generated boundary samples are capped to avoid routine multi-megabyte
  allocations; larger thresholds require explicit benchmark fixtures.
- Namespace recovery is descriptive. A single emitted source file cannot
  reproduce arbitrary compiled namespace assignment.
- `yara-python` 4.5.4 is the host test compiler. Exact 4.5.8 integration uses
  the Docker workflow.
- The 1,000-example corpus covers 20 generated structures and observes 43/118
  decoded opcodes. It is not representative of all real-world YARA rules.
- Phase 8 external recovery is 1,244/1,250 compatible files, covering every
  rule-containing unit at the two pinned revisions. The other six are validated
  zero-rule artifacts and do not enter the recovered-rule numerator. This does
  not imply coverage of arbitrary YARA source outside the pinned corpus.
- Pattern instruction recovery is compiler-version-specific. AC atom selection
  can split verification into backward and forward programs. Structured graph
  reduction is supported for selected compiler shapes; irreducible combinations
  are retained as diagnostics and rejected.
- Pattern language proofs exclude assertions, modifiers, greediness, offsets,
  lengths, and chain observations. Finite observable checks cover these only on
  generated inputs and are not a formal proof.
- Module reconstruction is limited to paths, signatures, indexes, and fields
  retained by verified bytecode. Runtime module values are not statically known.
- Exact raw code-section identity is sensitive to import placement. Reports
  therefore separate raw identity from normalized per-rule instruction plus IR
  identity.
- Base64 records discard plaintext and custom alphabets. Exact collision
  witnesses show distinct plaintext/alphabet source pairs can compile to
  identical relevant structures and identical matching semantics. Phase 8
  emits verified standard-alphabet canonical equivalents for the bounded
  corpus cases, not claims of original or globally unique source recovery.
- Historical runtime checks use yara-python 4.5.4. New Phase 8 acceptance uses
  the native exact YARA 4.5.8 oracle. Both remain finite evidence rather than
  proof of whole-scanner equivalence.
- The workspace and its parent have no applicable project `.git` metadata.
  Reproducibility uses a deterministic source archive and manifest while
  preserving exact compiler and corpus commits; no commit identifier is invented.
- The frozen Phase 9 holdout recovered 972/974 compatible files before
  adaptation. The post-adaptation 974/974 result is reported separately and is
  not an unseen estimate. Files are repository-correlated, and two compiled
  holdout artifacts are direct duplicates of development-corpus artifacts.
- Seven executable interpreter opcodes remain decoded-only because no source
  emitter exists in the pinned 4.5.8 compiler. Artificial hand-written
  bytecode is not treated as recoverable YARA source evidence.
- The standalone verifier is independent of primary project imports but checks
  selected serialized structure, not semantic execution or pattern-language
  equivalence. It found two exact-count regex cases whose internal greedy flag
  changes after canonical recompilation.
- Mailstrix source for 16,093 rules compiled with exact YARA 4.5.2 in an
  attested gVisor sandbox. The candidate is not byte-identical. Two rules
  differ by one `OP_HALT`, and ten rules differ in `GREEDY_REGEXP` or
  `DOT_ALL`. Finite scans of three samples agree after compiler string
  indexes are ignored. That is not whole-scanner equivalence or artifact
  acceptance. Six string externals are a shared empty serialized string, and
  `VBA` is the integer 0. Those slots are not a recovered scan-time
  environment. Sixty-two namespace records contain no rules and were not
  given dummy source. See `docs/PHASE19_1_MAILSTRIX_EXECUTION.md`.
- Stress and malformed-input measurements are bounded experiments, not
  complexity proofs. The reported peak memory values use macOS
  `/usr/bin/time -l` on the recorded host.
