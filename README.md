# YaraDec — compiler-aware YARA decompiler

YaraDec's primary job is to turn a supported serialized YARA ruleset back into
readable, canonical YARA source. It performs bounded static analysis in an
isolated local worker; it does not load the input into libyara, call a model, or
use a network service.

```sh
yaradec decompile compiled.yarc > recovered.yar
```

Use `--output recovered.yar` for an atomic file write, or `--bundle recovered`
when an input contains multiple artifacts or named namespaces. Decompilation is
fail-closed: incomplete recovery returns a nonzero status and emits no source.

The original goal is **semantic recovery**, not verbatim source recovery.
Compilation removes comments and formatting and can collapse distinct source
spellings into the same representation. YaraDec therefore emits one canonical
equivalent for its supported YARA arena and construct subset.

## Additional local capabilities

Release candidate **0.5.0rc3** consolidates three optional, explicit capabilities:

- **Core:** bounded deterministic recovery of supported compiled YARA arenas.
- **Verify:** scoped compiler/structure/proof/runtime evidence, with native jobs gated by Linux attestation.
- **Crypto:** separately installed inspection and supplied-key decryption; no keyless RSA break.

Start with [the local installation guide](docs/LOCAL_GUIDE.md). The core CLI and SDK
need no model weights. The `crypto` extra installs only the optional cryptographic
package. `yaradec diagnose` performs an offline check; `yaradec demo` exports a
benign installed example; `yaradec capabilities` lists precise limits. Existing CLI,
SDK imports, API and worker interfaces remain available.

The supported offline release target is **Apple silicon macOS / Python 3.13**.
Windows and generic Linux distribution are untested. Native verification is a
separate operator-provisioned Linux capability. The previous runtime authority has
expired; this release does not renew it or substitute an untrusted local runtime.

See [Phase26 qualification](docs/PHASE26_RELEASE_QUALIFICATION.md),
[Phase25 historical readiness](docs/PHASE25_PRODUCT_READINESS.md),
[crypto instructions](packages/yaradec-crypto/README.md), and the
[scientific manuscript](docs/PAPER_DRAFT.md). Local model assistance remains
experimental with no demonstrated incremental recovery. Source publication does not publish a release package or deploy a service.
Production signing, notarization and external-user acceptance remain separate gates.

The local scratch-model continuation and storage workflow are documented in
[the v0.10 evaluation report](artifacts/training/v010/README.md),
[the compact-target experiment](artifacts/training/v011/README.md), and
[artifact recovery instructions](artifacts/github/README.md). The 66.5M-parameter
model remains experimental: v0.13 recovered 63/192 structural development
examples, 18/24 inspected composition probes, and 1,230/1,230 regression cases.
It is not a deployment replacement for the deterministic decompiler. The
[v0.14 experiment](artifacts/training/v014/README.md) targets remaining composition
failures with lossless opcode/slot input tokens and verified validation-based
checkpoint selection, while reusing the archived corpus. Its completed results
improved the probe to 20/24 but lost earlier successes and five regression cases,
so v0.13 remains the trusted baseline. The [v0.15 continuation](artifacts/training/v015/README.md)
targets these losses and adds individual-case preservation to validation selection.
v0.15 restored all 1,230 regressions and recovered 24/24 probes, but still lost
11 earlier structural successes. The [v0.16 continuation](artifacts/training/v016/README.md)
adds identity-initialized layers for 73.9M parameters and checks preservation
against both references; it remains an experiment.
The [v0.17 decoding preflight](artifacts/training/v017/README.md) recovered
146/192 structural cases, all 24 probes, and all 1,230 regressions on frozen
weights using compiler-evidence-guided search. One earlier structural success
is still lost, and external deployment qualification remains unmet.
The [v0.18 operand-recovery reference](artifacts/training/v018/README.md) fixes
that case and preserves every earlier accepted case: 171/192 structural,
24/24 probes, and 1,230/1,230 regressions. It uses a bounded verified fallback
with up to two beam-8 passes. Further training is gated against this frozen
reference; the remaining structural failures and external qualification still
block deployment.

## Historical project documentation

The earlier release notes and research results below retain their original scope.
They are not current platform, attestation or model-readiness claims.

# YARA Research Decompiler

> Phase 14 release candidate 0.5.0rc1 adds an installed local-only contributor
> workflow, sealed first-attempt ledger, consented evidence bundles, external pilot
> records, and trusted host-bound attestation verification. Phase 13 executed the
> 12-test isolation suite under
> genuine `runsc` on Ubuntu ARM64 and cryptographically sealed the accepted host
> attestation. It also fixes Linux scanner-input permissions discovered by that
> run and packages the external intake and pilot workflows. See
> [Installation](docs/DEPLOYMENT.md), [API](docs/API.md), and the
> [Phase 14 readiness report](docs/PHASE14_READINESS.md).
> Private-beta readiness remains blocked: no authorized Class A/B cohort or real
> external participant was available. The accepted attestation applies only to
> its recorded VM; the ordinary local service remains fail-closed for exact jobs.
> Historical research results below are preserved and are not capacity claims.

Phase 13 private-beta work is documented in
[the contributor package](docs/PHASE13_CONTRIBUTOR_PACKAGE.md),
[pilot package](docs/PHASE13_PILOT_PACKAGE.md),
[retention policy](docs/DATA_RETENTION.md), and
[incident response guide](docs/INCIDENT_RESPONSE.md). Earlier boundary material is in
[the threat-boundary audit](docs/PHASE11_THREAT_AUDIT.md),
[partner intake guide](docs/PRIVATE_BETA_INTAKE.md), and
[Linux deployment profile](docs/PRIVATE_BETA_DEPLOYMENT.md). Native verification
and private-beta readiness remain disabled until the recorded gates pass. No
public endpoint, paid infrastructure, customer artifact, or model invocation was
used for this work. The Phase 11 baseline remains frozen and was reverified across
65,051 files before the 0.4.0 candidate was assembled.

External researchers can now use the installed local workflow without repository
scripts:

```sh
yaradec pilot doctor
yaradec pilot evaluate FILE --mode local --provenance provenance.json
yaradec pilot export .yaradec-pilot/INPUT_SHA256 \
  --consent export-consent.json --output evidence.json
yaradec pilot validate evidence.json
```

The included `tests/fixtures/production_namespaced.yarc` is a benign Class C
installation control and never counts as external evidence. See the
[Phase 14 contributor package](docs/PHASE14_CONTRIBUTOR_PACKAGE.md).

`yaradec` is a compiler-aware research prototype for serialized YARA 4.5.8
rules. It parses the arena format without loading the file in libyara,
disassembles condition bytecode, symbolically reconstructs a documented
subset, emits readable YARA, and measures behavioral agreement.

The goal is semantic recovery, not verbatim source recovery. Compilation
removes comments and formatting and can collapse forms such as `2 of them`
and an explicit string set into the same representation.

## Current supported subset

- Version-21, 12-section, 64-bit little-endian YARA compiler arenas.
- Namespaces, rule flags, tags, metadata, externals, and literal text strings.
- A typed compiled-pattern CFG and canonical Pattern IR for literal/nonliteral
  hex, wildcards, masks, gaps, chains, regex classes/assertions, nested
  alternation, forward/backward branches, canonical `*`, `+`, and `?` graphs,
  and validated greedy/ungreedy bounded or nested repetition frames.
- Deterministic XOR key-range inversion from retained plaintext plus complete
  Aho-Corasick atom/backtrack evidence.
- Constants, integer and string comparisons, arithmetic, `filesize`,
  integer reads, string presence/count/offset/length tests, boolean
  expressions, rule references, and common `of` sets.
- Canonical integer-range, integer-enumeration, text-enumeration, and
  string-set `for` loops, including nested loops and surrounding expressions.
- Typed array/dictionary iteration, indexed object access, module fields, and
  signature-aware compiler-preserved module function calls.
- Explicit zero-rule artifact classification and typed base64/base64wide
  ambiguity IR. A bounded constraint solver emits a standard-alphabet canonical
  candidate only when complete verifier paths determine one within stated bounds.
- Precedence-aware deterministic source generation.
- A native, version-attested YARA 4.5.8 scan oracle with deterministic rule and
  string-occurrence JSON, plus historical `yara-python` comparison.

Arbitrary custom-alphabet base64 inversion, noncanonical loop bytecode,
irreducible pattern graphs, and unverified branch merges are deliberately
rejected rather than guessed. Canonical base64 output is not a verbatim-source
claim. See [LIMITATIONS.md](docs/LIMITATIONS.md).

Phase 9 froze the Phase 8 archive before testing six additional pinned public
repositories. The unseen first pass recovered 972/974 compatible files
(99.7947%); post-adaptation recovery reached 974/974 after adding source-
verified unbounded hex-chain fragments. These results, denominators,
duplicates, independent-checker findings, and scientific limitations are kept
separate in [PHASE9_GENERALIZATION.md](docs/PHASE9_GENERALIZATION.md).

## Set up

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev,yara]'
.venv/bin/yaradec doctor
.venv/bin/python -m pytest -q
.venv/bin/ruff check src tests
.venv/bin/mypy src/yaradec
```

`yara-python==4.5.4` is used for fast local round-trip tests because its arena
version and instruction set match the pinned target. Exact YARA 4.5.8 output
is checked in an isolated Ubuntu container:

```bash
./scripts/verify_yara_4_5_8.sh
```

The script builds tag `v4.5.8` at commit `84b0e3cc…`, runs YARA's upstream
test suite in the image, compiles the nonmalicious fixtures, recovers them on
the host, and writes reports under `build/yara-4.5.8/`.

## CLI

```bash
yaradec doctor
yaradec inspect compiled.yarc --json
yaradec disasm compiled.yarc
yaradec patterns compiled.yarc --json
yaradec ir compiled.yarc --json
yaradec recover compiled.yarc -o recovered.yar
yaradec validate compiled.yarc recovered.yar --trust-compiled --json
yaradec validate compiled.yarc recovered.yar --trust-compiled \
  --runtime exact-4.5.8 --json
yaradec llm-experiment compiled.yarc --model llama3.2:3b --json
yaradec coverage build/yara-4.5.8/*.yarc -o build/research/coverage.json
./scripts/build_synthetic_corpus.sh 1000 458
yaradec benchmark build/synthetic/seed-458-count-1000 --limit 9
yaradec benchmark-deterministic build/synthetic/seed-458-count-1000 --split test
yaradec external-fetch configs/external_sources.json build/external/sources
yaradec external-analyze build/external/evaluation build/external/sources
yaradec external-finalize build/external/evaluation
yaradec external-behavior build/external/evaluation
yaradec external-observables build/external/evaluation
yaradec pattern-failures build/external/evaluation/external-records.jsonl \
  build/external/evaluation -o build/external/evaluation/failure-inventory.json
./scripts/build_pattern_corpus.sh 150 5458
yaradec pattern-benchmark build/pattern-synthetic/seed-5458-count-150
./scripts/compile_pattern_transformations.sh
./scripts/run_mutation_audit.sh
.venv/bin/python scripts/verify_empty_artifact.py
.venv/bin/python scripts/reproducibility_audit.py
.venv/bin/python scripts/run_phase8_exact_external.py all
.venv/bin/python scripts/build_phase8_base64_inventory.py
.venv/bin/python scripts/run_independent_checker_audit.py
.venv/bin/python scripts/create_phase8_snapshot.py
./scripts/run_cleanroom.sh
.venv/bin/python scripts/phase8_release_audit.py
.venv/bin/python scripts/verify_frozen_phase8.py
.venv/bin/python scripts/run_phase9_independent_audit.py
.venv/bin/python scripts/run_phase9_observable_oracle.py
.venv/bin/python scripts/run_phase9_control_flow.py
.venv/bin/python scripts/run_phase9_robustness.py
.venv/bin/python scripts/run_phase9_prior_work.py
./scripts/demo_phase9.sh
.venv/bin/python scripts/phase9_release_audit.py
yaradec coverage-matrix build/research/coverage.json \
  build/external/evaluation/external-summary.json -o build/research/coverage-matrix.json
```

Only pass `--trust-compiled` for an artifact you created or otherwise trust.
YARA warns that loading untrusted compiled rules with libyara is unsafe. The
parser, inspector, disassembler, and recovery pipeline do not load compiled
input through libyara.

`llm-experiment` sends only recovered IR and deterministic source to the local
Ollama endpoint. A proposal is accepted only if it compiles and its condition
bytecode is identical to the original. It never silently replaces deterministic
output, and it never claims formal equivalence.

The synthetic workflow writes exact 4.5.8 binaries, enriched instruction/IR
records, structure-grouped splits, validation evidence, and MLX-LM-compatible
`train.jsonl`, `valid.jsonl`, and `test.jsonl`. The checked-in training
configuration has `train: false`; generation and benchmarking do not train a
model.

## Research records

- [Architecture](docs/ARCHITECTURE.md)
- [Format notes](docs/FORMAT_NOTES.md)
- [Implementation status](docs/IMPLEMENTATION_STATUS.md)
- [Benchmarks](docs/BENCHMARKS.md)
- [Research log](docs/RESEARCH_LOG.md)
- [Decisions](docs/DECISIONS.md)
- [Security](docs/SECURITY.md)
- [External evaluation](docs/EXTERNAL_EVALUATION.md)
- [Compiled pattern recovery](docs/PATTERN_RECOVERY.md)
- [Pattern graph IR and equivalence](docs/PATTERN_GRAPH_IR.md)
- [Phase 6 pattern recovery research chapter](docs/PHASE6_PATTERN_RECOVERY.md)
- [Phase 7 exact recovery and ambiguity results](docs/PHASE7_EXACT_RECOVERY.md)
- [Phase 8 exact runtime and canonical inversion](docs/PHASE8_EXACT_RUNTIME_BASE64.md)
- [Phase 9 independent generalization](docs/PHASE9_GENERALIZATION.md)
- [Advisor-facing research summary](docs/ADVISOR_SUMMARY.md)
- [Clean-room reproducibility audit](docs/REPRODUCIBILITY.md)
- [Research paper draft](docs/PAPER_DRAFT.md)
- [Opcode and construct coverage](docs/OPCODE_COVERAGE.md)
- [Failure taxonomy](docs/FAILURE_TAXONOMY.md)
- [Constrained AI repair](docs/AI_REPAIR_EXPERIMENTS.md)
- [Consolidated research summary](docs/RESEARCH_SUMMARY.md)
