# External evaluation

## Pinned sources

The evaluation uses source only to compile candidates and to assign post-hoc
construct labels. The recovery process receives only the resulting `.yarc`
file. External rule text is not copied into repository datasets.

- `Yara-Rules/rules`, revision `0f93570194a80d2f2032869055808b0ddcdfb360`,
  GNU GPL-2.0, attributed to the repository contributors.
- `Neo23x0/signature-base`, revision
  `eb8c53cb08ed103d031fe9c98d1d23e94904839d`, Detection Rule License 1.1
  with per-rule exceptions, attributed to Florian Roth and contributors.

The machine-readable provenance and license URLs are in
`configs/external_sources.json`. The source checkouts live under ignored build
artifacts and must not be redistributed without following their licenses.

## Reproduction

```bash
yaradec external-fetch configs/external_sources.json build/external/sources
docker run --rm -v "$PWD:/workspace" -w /workspace yaradec-yara:4.5.8 \
  bash scripts/compile_external_corpus.sh SOURCE_ROOT REPOSITORY REVISION OUTPUT_ROOT
yaradec external-analyze build/external/evaluation build/external/sources
docker run --rm -v "$PWD:/workspace" -w /workspace yaradec-yara:4.5.8 \
  bash scripts/compile_external_recoveries.sh /workspace/build/external/evaluation
yaradec external-finalize build/external/evaluation
python scripts/run_phase8_exact_external.py \
  build/external/evaluation build/external/phase8-exact-runtime
```

The historical `external-behavior` and `external-observables` commands use the
installed Python binding. Phase 8 uses the pinned native 4.5.8 oracle as the
primary runtime result and retains the Python run only as a labeled cross-check.

## 2026-11-14 compiled-pattern results

- Collected files: 1,321.
- Exact YARA 4.5.8 compatible: 1,250; incompatible: 71. Failures and compiler
  diagnostics remain in the manifest.
- Pre-pattern baseline: 595/1,250 complete files (47.60%). The preserved
  baseline is `external-summary-pre-pattern.json`.
- Complete deterministic file recovery after compiled-pattern decoding:
  1,025/1,250 (82.00%), a gain of 430 files and 34.40 percentage points.
- Coverage relative to every collected file, including incompatible inputs:
  1,025/1,321 (77.59%); exact-compiler compatibility was 94.63%.
- Compiled rule instances: 28,458, including 10,367 repeated include
  instances; 26,240 recovered (92.21%).
- Unique repository/identifier pairs: 18,091; 16,505 recovered (91.23%). This
  deduplication may merge unrelated same-named rules and is reported alongside
  the raw instance metric.
- All 1,025 complete files recompiled with exact 4.5.8. All had identical
  normalized condition instructions, typed IR, and canonical pattern records.
  Raw code sections were identical for 1,014; normalization accounts for
  canonical import placement and source-equivalent set-member ordering.
- Pattern-directed and predicate-directed validation: 31,053/31,053 samples
  agreed across all 1,025 verified files. This is finite evidence, not formal
  equivalence.
- Compiled pattern instances, including repeated includes: hex 26,710/31,922
  recovered (83.67%); regex 396/1,139 (34.77%); xor 0/13; base64 0/42;
  base64wide 0/6.

The reports are `build/external/evaluation/external-summary.json`,
`external-records.jsonl`, and `external-behavior-summary.json`.

The remaining 2,218 unresolved compiled rule instances contain a regex, hex,
xor, or base64 string outside the verified subset. This result is not hidden by
reporting only compatible or supported examples. Pattern-family counts include
rules repeated through includes and are labeled as such in the JSON report.
The regenerated 100-case unresolved benchmark contains one class-A missing
pattern instruction case, 83 class-B graph cases, and 16 class-C information-
loss cases.

## 2026-11-14 structured pattern-graph results

The fixed comparison baseline is
`build/external/baselines/phase5-1025/`; it preserves the 1,025/1,250 result,
corpus/compiler revisions, manifests, hashes, and prior validation reports.
New results are isolated under `build/external/phase5-evaluation/`.

- Complete recovery: 1,154/1,250 (92.32%), an incremental 129 files over the
  frozen 1,025 baseline and 559 over the original 595 result.
- Rule instances: 28,288/28,458 (99.40%); unique repository/identifier pairs:
  17,937/18,091 (99.15%).
- Pattern instances including repeated includes: hex 31,921/31,922 (99.997%)
  and regex 706/1,139 (61.90%); XOR/base64 remain fail-closed.
- Exact recompilation: 1,154/1,154. Normalized condition instructions, typed
  condition IR, and canonical pattern records were identical for all 1,154;
  raw code sections were identical for 1,142.
- Pattern graph comparison: 12,153 proven equivalent under the assertion-free
  byte-language model, zero counterexamples, and 35,981 non-graph records
  marked not applicable.
- Rule-decision validation: 34,880/34,880. Match-observable validation:
  34,880/34,880 across identifier, count, offset, length, and data. These are
  finite tests, not a proof.
- Recorded wall runtimes: analysis 22.74 s, exact finalization 21.29 s,
  rule-decision validation 11.65 s, and observable validation 11.59 s on the
  development host.
- Remaining unresolved files: 96. The exhaustive inventory identifies bounded
  or nested repetition in 74, branch graphs in 74, backward control flow in 42,
  base64 in 14, XOR in five, and two decoder-failure files. Features overlap.

No compatible input was removed from the denominator. No Ollama call, model
download, training, or fine-tuning occurred.

## 2026-11-15 high-coverage pattern recovery

The Phase 5 result was frozen before new evaluation at
`build/external/baselines/phase6-1154/`. Phase 6 outputs are isolated under
`build/external/phase6-evaluation/`.

- Preliminary deterministic recovery: 1,230/1,250 files (98.40%). The exact
  acceptance gates reject one condition candidate, leaving 1,229/1,250
  verified complete files (98.32%).
- Verified gain over Phase 5: 75 files. The machine-readable, overlap-aware
  attribution records repetition in 70 newly verified files, branch graphs in
  59, backward control flow in 27, XOR in five, a decoder defect in one, and
  masked-literal canonicalization in one. These counts overlap and must not be
  summed.
- Rule instances recovered before exact source gates: 28,439/28,458 (99.933%);
  unique repository/identifier pairs: 18,072/18,091 (99.895%).
- Pattern instances including repeated includes: hex 31,922/31,922, regex
  1,139/1,139, and XOR 13/13. Base64 remains 0/42 and base64wide 0/6.
- Exact recompilation: 1,229/1,230 candidates compiled. All 1,229 compiled
  candidates preserved normalized condition instructions, typed condition IR,
  and canonical pattern records. Raw code sections were identical for 1,214.
- Pattern graph results: 19,175 proven equivalent and 50,027 not applicable;
  no counterexample, unsupported, or inconclusive result was accepted.
- Directed validation: 37,142/37,142 rule decisions and 37,142/37,142 complete
  match-observable comparisons agreed across all 1,229 verified files. This is
  finite evidence, not formal equivalence.
- Single-run host measurements: analysis 26.16 s / 890,978,304-byte peak RSS;
  exact finalization 55.66 s / 1,749,909,504 bytes; decision validation 28.76 s /
  1,029,783,552 bytes; observable validation 28.84 s / 1,031,421,952 bytes.
- Remaining compatible inputs: 21. Fourteen contain base64 transformations,
  six compile to arenas with zero rule records, and `gen_webshells.yar` is
  rejected because reconstructed overloaded `math.deviation` calls fail exact
  recompilation.

The exhaustive blocker matrix is `pattern-failure-inventory.json`; newly
verified file names and non-additive attribution are in
`phase6-attribution.json`. No input was removed, no model was invoked or
downloaded, and training remained disabled.

## 2026-11-15 Phase 7 exact acceptance

- The denominator is unchanged: 1,250 compatible units. Of these, 1,244 contain
  compiled rules and six are validated empty artifacts.
- `gen_webshells.yar` now exact-compiles after recovery of the selected `iif`
  signature and its `89.0` argument. Accepted recovery is 1,230/1,250 (98.40%).
- All 1,230 candidates compile under exact 4.5.8 and preserve normalized
  condition instructions, typed IR, and pattern records. Restricted pattern
  comparison records 19,666 proofs.
- Directed rule decisions and complete match observables each agree on
  37,174/37,174 samples, with zero disagreement. These are finite tests.
- The only 14 unresolved compatible units contain base64/base64wide patterns.
  Typed ambiguity IR retains compiled evidence without guessing source.
- Finalization peak RSS is 944,537,600 bytes, down 46.02% from Phase 6; runtime
  is 59.68 seconds.

## 2026-11-16 Phase 8 exact runtime and bounded base64 inverse

- The denominator remains 1,250 exact-compiler-compatible units: 1,244 contain
  rules and six are validated empty artifacts. Every rule-containing unit is
  now accepted; the overall-denominator result is 1,244/1,250 (99.52%).
- All 28,458 compiled rule instances and all 18,091 unique
  repository/identifier pairs are recovered. Every accepted candidate passes
  exact compilation, normalized condition, typed IR, canonical pattern, and
  applicable restricted graph gates. There are 19,674 restricted proofs.
- The bounded base64 inverse recovered all 42 base64 and six base64wide pattern
  instances. The 48 candidates passed exact structural and runtime gates. They
  are canonical equivalents inside the stated model, not verbatim or globally
  unique source claims.
- The native libyara 4.5.8 oracle agreed on 37,610/37,610 complete directed
  observations across 1,244 original/recovered pairs. It reported zero scanner
  warnings, scanner errors, or disagreements. Fast mode was disabled.
- A labeled cross-check between yara-python 4.5.4 and the native 4.5.8 oracle
  agreed on 37,610/37,610 public-observable fingerprints.
- An independent standard-library structural checker accepted 1,250/1,250
  compiled artifacts and rejected all five deliberate mutations. Its scope is
  arena structure and condition instruction framing, not semantic equivalence.
- Single-run analysis/finalization measurements were 28.85 s / 915,947,520 B
  and 60.47 s / 916,144,128 B peak RSS. Runtime agreement remains finite
  evidence, not formal equivalence.

Machine-readable reports are
`build/external/evaluation/external-summary.json`,
`build/external/phase8-exact-runtime/exact-observable-summary.json`,
`build/external/phase8-exact-runtime/python-native-summary.json`,
`build/base64-inverse/phase8-base64-inventory.json`, and
`build/independent-checker/phase8-audit.json`.
