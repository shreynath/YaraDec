# Phase 20.1 — Final discrepancy closure and regression integrity

## A. Baseline and preservation

The five Phase 20 discrepancies are explainable under a restricted matching model:
four bounded-repeat representation differences and one literal optimization
difference. No recovered source was changed and no candidate was rebuilt.
This closes the five **classifications**, not arbitrary whole-scanner equivalence.
The implementation remains deterministic. No model was trained or used for recovery.

The original SHA-256 is
`f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700`.
The unchanged `build/phase19_2/recompiled.yarc` SHA-256 is
`0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e`.
Both were hashed again before analysis and on the VM before scanning. Neither
was loaded into an unsandboxed libyara process.

The frozen source manifest SHA-256 is
`12e0d786ab86ec58e03fa013383443e437cc41980a765bf2ca8883f534e2f812`.
Every namespace file listed in that manifest was checked against its recorded
hash. The 62 empty namespace submissions remain part of the earlier compile;
no dummy rules were introduced. Historical summaries 19.2, 19.3 and 20 all bind
to the candidate above. Phase 19.1's different candidate is not reused as proof
of the current artifact. `source-bundle-validation.json`, `baseline.json` and
`preservation-manifest.json` retain the checks and frozen evidence identities.
All Phase 20.1 paths below are relative to `build/phase20_1/` unless specified.

A fresh `phase20_audit` comparison reproduced the entire prior ledger exactly:
16,093 rows, 16,093 unique namespace/rule identities, 89,288 strings on each
side, equal sets of 2,507 namespaces, and no missing or duplicate rule rows.
String correspondence retains each rule's string ordinal and identifier.
The unmodified raw comparison is in `structural/`; it still has five graph or
flag discrepancies. The proof overlay is in `rule-status.jsonl`, and all five
before/after transitions are in `status-transitions.json`. The other 16,088
classifications were retained.

Exact compiler: YARA 4.5.2, commit
`688268d83983a0d61bb68ef3d8dfd28102b7d1b4`. Source was extracted from the existing
pinned compiler image, whose Git HEAD was checked during the fresh upstream
run. Relevant source files and their archive are in `upstream/`. The sandbox
image remains
`sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270`.

The signed attestation was validated with the existing public trust record,
without reading or modifying the signing key. Current host identity,
Docker identity/version, runsc binary hash/version, cgroup controllers,
architecture, kernel, policy digest and image digest matched the signed
bindings. Boot identity remained `4e3a9002-b393-459f-9480-3e92f66f58e3`.
`environment.json` and the runtime before/after records contain the validation.
The signature expires on 2026-12-04; expiry was checked at execution time.

## B. PostgreSQL and regression verification

The existing project cluster was **stopped**, not absent or misconfigured:
`pg_ctl status` reported no server; `pg_controldata` reported `shut down`, with
its last control update on November 28 at 20:37 local time. Its version file
was 18 and its saved command named port 55432. The old report's connection
refusals were real failures. The unrelated Homebrew PostgreSQL server was
left running and untouched.

`scripts/phase20_1_regression.py` now provides a reproducible disposable test
harness using the established development PostgreSQL 18.3 installation.
It creates a private temporary cluster, explicitly requests UTF8 with locale C,
creates role `yaradec_test` and database `yaradec_phase20_1`, and checks the
server and client encodings through psycopg before pytest. TCP is disabled;
a 0700 temporary directory contains the Unix socket. Local trust authentication
is limited by that directory, and host authentication is rejected. The DSN
explicitly names the socket, port, database and role. Startup and shutdown have
30-second bounds; each pytest run has a 300-second bound. Cleanup runs in
`finally`, stops the owned server, and removes the temporary cluster. This is
the established development major version, not a claim of fresh PostgreSQL
17.5 production deployment testing.

The initial repaired baseline was 9/9 integration tests and 211/211 complete
suite tests passing. The final suite, after adding the independent checker
regressions, passed **220 tests**, including all nine database tests, with zero
errors or skips (5.99 seconds). It is recorded in `full-pytest.log` and
`regression.json`. The only
warning is the existing Starlette deprecation warning, not a database error.

Fresh additional checks:

- Ruff over `src`, `tests`, and all Phase 20.1 scripts: see `ruff.log`.
- Mypy over `src`: clean, 75 source files (`mypy.log`).
- Exact YARA 4.5.2 upstream `make check`: 17 passed; zero failed, skipped or errors.
- Exact YARA 4.5.8 upstream `make check`: 19 passed; zero failed, skipped or errors.
- Existing 4.5.8 Docker oracle regression tests ran as part of the complete suite.
- The original isolation suite, with the exact signed suite digest, ran freshly
  against the 4.5.2 runsc image: all 12 probes passed (`isolation/isolation-report.json`).
- The existing release audit was rerun into this directory, followed by two
  reproducible source builds, two reproducible wheel builds, archive inspection,
  clean installation, doctor, and contributor evaluate/export/validate workflow.
  See `historical-evidence-audit.json`, `release-run.log`, and `release/manifest.json`.

The isolation script also emits a legacy unsigned v1 attestation with a
hardcoded 4.5.8 runtime label. That output is preserved verbatim and **is not
used as a 4.5.2 attestation**. The fresh probe report identifies the actual
image; the existing signed v2 attestation and independently inspected labels
establish the runtime identity. No trust or security boundary was relaxed.
The release manifest references the existing dependency lock and historical
SBOM; the build checks are fresh, but that SBOM is not a new vulnerability scan.
No release, publication, hosted deployment, or external outreach occurred.
The final build regenerated `src/yaradec.egg-info/SOURCES.txt`; the freeze recheck
records that packaging-only change explicitly. All frozen implementation/test
files and all 2,551 preserved historical evidence files remained unchanged.

## C. The five rules

`five-rule-ledger.json` preserves each namespace and rule separately, original
and candidate string indexes/flags/payloads, recovered Pattern IR and source,
condition instructions, every atom path and backtrack, AC pool references,
actual forward/backward entry offsets, reachable instruction bytes and branch
edges. `compiler-fixtures.json` records compiler-generated control shapes;
`restricted-proofs.json` records full accepting path traces with stack counters,
input lengths and relative PCs. These records are bound to both arena hashes.

### 1. `sigbase-gen_webshells.yar` / `WEBSHELL_JSP_By_String`

String `$jstring21`, flags `0x10039` on both sides, has ASCII and wide atoms
`5c7575` / backtrack 3 and `5c007500` / backtrack 4. Both backward programs are
only `MATCH`, consuming no prefix. The original forward program starts with
backslash, `u`, **another consuming `u` at relative offset 4**, then a greedy
repeat frame at offset 6 with bounds 0..49, followed by one optional greedy `u`
and `00`. The candidate starts with backslash and one `u`, then a frame at
offset 4 with bounds 1..50, the same optional `u`, and `00`.

The extra literal is reachable and consumes input. It is not dead code.
Its contribution is offset by the repeat bounds: both accept exactly backslash,
2..52 `u` bytes, then `00`. The original has 11 reachable instructions and the
candidate 10. The raw difference remains. The compiler-generated sources
`/\\uu{1,51}00/` and `/\\u{2,52}00/` reproduce the two shapes exactly, including
atom paths and entry points. These are explanatory controls, not a claim about
the publisher's original source spelling.

The independent interpreter exhausts 100 accepting paths per side, covering
51 distinct words. It explores 502 original and 503 candidate states including
PC, consumed word, and initialized repeat-counter stack. All accepted words
are prefix-free. Consequently one verifier origin cannot accept different
lengths on the same input, so differing branch schedules cannot change greedy
match selection. ASCII lengths are 5..55; wide lengths are 10..110. ASCII and
wide confirmations cannot overlap at the same start for this pattern because
the byte after backslash must respectively be `u` or NUL.

Runtime witnesses cover counts 0..54, both encodings, offsets, repeated
occurrences, truncation, changed prefix/suffix, and continuation. The 21-hit
sample also exercises the condition's `#jstring21 > 20` branch. The historical
five-byte witness is retained as historical evidence; it is not the proof.
Primary status: **PROVEN_EQUIVALENT_WITHIN_MODEL**.

### 2. `yaraforge-yara-rules-full.yar` / `SIGNATURE_BASE_WEBSHELL_JSP_By_String`

This copy has its own rule/string indexes and AC pool entries in the ledger.
Its actual programs, flags and atom paths have the same forms as rule 1;
its proof was executed and recorded separately, with the same 100-path,
51-word result and the same model restrictions. Its own condition and runtime
occurrences remain separately identified. Primary status:
**PROVEN_EQUIVALENT_WITHIN_MODEL**.

### 3. `sigbase-susp_vulndriver_hp_hardware_diagnostics_etdsupp_may23.yar` / `SUSP_VulnDriver_HP_Hardware_Diagnostics_Etdsupp_May23`

String `$s3`, flags `0x11029` on both sides, uses atom `bd04effe`, backtrack 4.
The forward verifier is byte-for-byte equal after relocation of its entry and
relative graph offsets. It consumes the four-byte signature and twelve more
bytes through the two existing version alternatives. The difference is in the
backward verifier: 37 original versus 36 candidate instructions.

The original begins with a 0..3 repeat frame over NUL, then an optional NUL,
then two mandatory NULs, then the reverse of the 29-byte prefix ending in `O`.
The candidate begins with one NUL, a 1..4 frame over NUL, an optional NUL, then
that same reversed prefix. Thus both accept 2..6 NULs before the identical
remaining backward suffix. This is directional input consumption: scanner
backward execution starts **before** the atom origin.

The independent interpreter exhausts eight accepting paths on each side and
five distinct backward words, exploring 271 original and 258 candidate states.
The repeat frame is initialized at START, incremented at END, loops until the
minimum, forks while below the maximum, and pops on exit. Every accepting path
has an empty stack. All five backward words are prefix-free, giving a unique
start offset for a successful atom confirmation. Forward length is 16;
backward lengths are 31..35; complete match lengths are 47..51. Both sides
therefore supply the same offset/length pair to the shared match callback.

Exact compiler fixtures reproduce the original with the trailing prefix NULs
written as two explicit NULs plus `{0,4}`, and the candidate with `{2,6}`.
All forward/backward graph bytes and atoms match the respective frozen forms.
Runtime inputs exercise NUL counts 0..8, both version branches, boundary and
shifted origins, repeats, all truncation lengths, and an invalid version class.
The concatenated truncation sample can admit completions across separators;
its observed hits are preserved, and it is not treated as a set of isolated
negative tests. The prior HP `$s2` PDB witness did not reach this verifier;
the new inputs do.
The enclosing condition also requires the two other strings and binary-header
checks, so a `$s3` occurrence is not reported as a positive HP rule test.
Primary status: **PROVEN_EQUIVALENT_WITHIN_MODEL**.

### 4. `yaraforge-yara-rules-full.yar` / `SIGNATURE_BASE_SUSP_Vulndriver_HP_Hardware_Diagnostics_Etdsupp_May23`

This copy is retained separately. Its independent proof again covers the
actual 37/36-instruction backward programs, eight paths and five words, with
its own atom references, offsets, condition and runtime observations. Primary
status: **PROVEN_EQUIVALENT_WITHIN_MODEL**.

### 5. `yaraforge-yara-rules-full.yar` / `DEADBITS_Watchdog_Botnet`

String `$payload` has original flags `0x22d`, candidate flags `0x62d`; the exact
delta is `STRING_FLAGS_LITERAL` (`0x400`). Both are ASCII/nocase, not wide,
fullword, chained or fixed-offset. The eight bytes are `7061796c6f616473`.
The original forward verifier is eight `LITERAL`s then `MATCH`; its backward
program is **only `MATCH`**, not a reversed eight-byte payload. It confirms
zero bytes before the atom. The candidate stores the eight-byte literal and
has null verifier references.

Both have all 16 case variants of the leading four-byte atom and backtrack 4.
The independent checker validates every selected pool reference and each trie
path, checks complete pool coverage, and confirms that verification starts at
the payload origin. The literal is longer than the four-byte atom, so the
candidate must compare the full payload; it cannot use the fits-in-atom shortcut.

In exact 4.5.2 `yr_re_ast_extract_literal`, a range node prevents literal AST
extraction, even when `{1}?` emits one literal. `/payloads{1}?/ nocase` reproduces
the original program and `/payloads/ nocase` the optimized candidate. The
ungreedy fixed quantifier avoids adding GREEDY_REGEXP. Both comparisons use
`yr_lowercase` for every byte and enforce available input length. Both feed
length 8 and the same start into the same offset-deduplicating match list.

This proves the relevant fixed-literal matching observations under the stated
scanner model, not that all LITERAL flag differences are harmless. A controlled
mutation sets LITERAL on the nonliteral fixture **without providing a payload**:
under the attested scanner, six occurrences become zero and the rule changes
true to false. That mismatch is preserved in `literal-mutation-runtime.json`.
The proof checker rejects mismatched payloads, lengths, backward prefixes or
raw flag bindings. The frozen Mailstrix candidate was not mutated.

Runtime witnesses include all 256 case permutations, adjacent repeats, offsets
0..8, proper-prefix truncations, every single-byte position mutation and a wide
encoding. The literal has no nonempty proper prefix equal to a suffix, so
self-overlapping exact occurrences are impossible. The condition still requires
ELF magic and other strings; `$payload` hits alone do not satisfy it.
Primary status: **COMPILER_OPTIMIZATION_DIFFERENCE**.

### Source-backed semantics and independence

The pinned files in `upstream/libyara/` provide the relevant implementation:

- `re_grammar.y:295` and `:318`: greedy and ungreedy range AST construction.
- `re.c:1008`: range prolog/repeat/split/epilog emission and atom-entry rationale;
  `:1178`: backward code references point after the associated emitted node.
- `re.c:1541`: repeat stack initialization; `:1563`: increment, fork, loop, pop.
- `re.c:1761`: backward input direction and boundary; `:1834`: nocase literal;
  `:1997`: acceptance, exhaustive callbacks and forward priority behavior.
- `atoms.c:550` and `ahocorasick.c:822`: atom verifier references and backtrack.
- `scan.c:787`: forward verification followed by exhaustive backward verification;
  `:671`: total length; `:290`: insertion/deduplication; `:1079`: literal dispatch.
- `re.c:306`, `parser.c:487`: AST literal detection and literal flag selection;
  `scan.c:161`: literal nocase comparison.

The hex grammar and chaining paths were inspected; these five affected strings
are regexes, have no chain references and require no hex/chaining normalization.
The historical wildcard proof remains separately restricted.

The production decoder, CFG builder, source renderer, IR proof engine and
Phase 20 comparator share some parsing/opcode infrastructure. They are not
five independent implementations. Phase 20.1's standalone checker imports none
of them. It reads raw section tables, string headers, rule/namespace identities,
AC pools and graph bytes directly, using constants checked against the pinned
source. Its finite symbolic interpreter executes repeat stacks and branch
order directly; it does not consume reconstructed IR or rendered source.
The extraction ledger supplies entry candidates, but every supplied reference,
byte and selected atom is independently rebound to the original arena bytes.
The native scanner is upstream libyara with a project-owned record collector;
the collector is not a second implementation of regex matching.

The finite interpreter supports only literal, match, relative jump, split and
bounded-repeat opcodes. CLASS is decoded only for raw-graph correspondence of
the identical HP forward side. Unsupported symbolic opcodes, excessive paths,
unbounded execution and invalid stack/branch states fail closed. It does not
prove equivalence of resource exhaustion, timeout timing, module callbacks,
all possible external assignments or all scanner environments. Prefix-free
acceptance is necessary for this argument about branch priority and length;
the checker does not generalize it to arbitrary alternation or greediness.

Nine new regression tests cover changed literal, repeat bound, branch target,
backward instruction/direction, match length, invalid stack, unsupported opcode,
missing graph evidence, literal payload/length and raw flag mutation. Their
scope is this selected interpreter subset, not an entire opcode family.
Compiler controls additionally vary prefixes, lower/upper bounds, greediness,
optional groups, branch order and overlapping alternatives. Shape equality is
claimed only where `compiler-fixtures.json` explicitly records it. Fixture flag
differences caused by LAST_IN_RULE/SINGLE_MATCH context remain visible there.

## D. Changes and reproducibility

No production decoder, IR, renderer or security boundary was changed. No named
rule patch was added. The new files are the `scripts/phase20_1_*.py` extraction,
independent proof, fixture, witness, regression, runtime, ledger and release
tools, `tests/test_phase20_1.py`, and this report. `MANIFEST.in` includes the
standalone proof checker because the new packaged tests import it.

The candidate remains the frozen Phase 19.2 file. The proof evidence explains
representation changes already introduced by the general canonical renderer;
it does not justify changing source just to reproduce instruction layout.

Reproduction order from repository root:

1. Run `scripts/phase20_1_regression.py` using `.venv/bin/python`.
2. Run `scripts/phase20_1_extract.py`, then `scripts/phase20_1_proof.py`.
3. Run `scripts/phase20_1_witnesses.py`; compile its project controls using the
   pinned 4.5.2 compiler image; run `scripts/phase20_1_fixtures.py`.
4. Run `phase20_audit.main()` with `OUT=Path('build/phase20_1/structural')`;
   run `scripts/phase20_1_ledger.py`. Do not run the default audit output over
   frozen Phase 20 evidence.
5. Validate the existing signed trust record on the VM, then run the VM-only
   `scripts/phase20_1_runtime.py`. Its input SHA checks and recorded Docker
   arguments preserve the same runtime policy. Results include raw compressed
   records; never reduce them by dropping matched bytes.
6. Run the regression, Ruff, Mypy and release checks again after implementation
   changes. Release outputs are redirected to Phase 20.1; old releases are preserved.

## E. Acceptance and runtime

Classification counts are 16,076 exact normalized matches, seven previously
allowlisted greedy-flag differences, nine restricted proofs (five historical
plus four new), and one new compiler optimization difference. Total: 16,093.
No classification remains unresolved. There are zero confirmed source defects
and zero repaired sources. Five raw representation differences remain; they
were explained, not erased. Restricted proofs have not been promoted to
unrestricted proofs.

The final runtime result is **84/84 semantic agreements, zero scan errors and
zero warnings**. Raw arrays differed in all 84 cases because of compiler string
indexes. Three unique rules were positive: the two JSP rules and
`ESET_Not_Ms_PRIVATE`. Fourteen unique rules had at least one string occurrence.
Each JSP target had 177 occurrences across 53 positive-string samples; each HP
target had 23 across 11 samples; Watchdog had 271 across three samples. All five
target strings were positively exercised, but only two of the five enclosing
rules were positive. The 16,093-rule denominator is structural coverage, not
positive runtime coverage. `five-rule-dispositions.json` retains each copy
separately. No OOM or nonzero container exit occurred; compressed raw report
hashes were verified after transfer (`runtime/integrity-checks.json`).

The final runtime totals and coverage are in `runtime-summary.json`. The corpus
contains 84 separately scanned files with fixed byte/hash manifests. Each side
uses the same sample, scanner flags (`fast_mode=false`), seven serialized
external slots (six empty strings and integer `VBA=0`), module configuration
and timeout policy. There are no external overrides (`externals={}` in the
native output); the actual seven serialized values were independently read
from both arenas and verified equal in `external-defaults.json`. Libyara’s
internal timeout is 0 on both sides; the process has a 150-second batch bound.
The run uses 6 GiB memory/swap, four CPUs, 256 PIDs,
network none, read-only root, dropped capabilities, no-new-privileges and UID
10001. Batches are bounded to six samples and 150 seconds. All string indexes
are normalized away; matched bytes, lengths, offsets, occurrence identities,
rule decisions, errors and warnings remain in the comparison.

These are finite observations. Positive string coverage of the five targets
is distinguished from positive enclosing-rule coverage and from the 16,093
structural classifications. No source-backed claim here establishes arbitrary
module/external behavior. The repeated-import issue from earlier phases remains
outside this closure. Whole-artifact semantic acceptance is **INCONCLUSIVE**.
Byte identity is **false**: the hashes and serialized sizes differ.

## F. Independent generalization

The final holdout search record and frozen implementation identity are in
`generalization.json` and `implementation-freeze.json`. Mailstrix remains
**development-exposed**, not an untouched holdout. The older public inventory
has only one compatible version-21 arena; its incompatible artifacts are not
counted as new successes. Any new first-pass analysis must use the frozen
implementation before adaptation. Project compiler controls are not holdouts.

A fresh bounded search inspected APKiD, CAPEv2, YARA Forge and YaraVM. The
YARA Forge 20261129 core ZIP contains a source `.yar` file, not a compiled arena;
its entry list and download hash are retained. CAPEv2's current Windows `bin`
listing contains no YARA-named binary. These are observations of the reviewed
locations, not proof that no other artifact exists.

[YaraVM](https://github.com/milankovo/YaraVM) independently distributes
`compiled_rules/test.yar.bin` at revision
`3b4e357faf65097b0f7b444cc0199398c81e5253`. The 7,501-byte file has SHA-256
`a382bc16a818e2564581606cb8a5deb8ac12bead0b3eb86acc1763533e79ee45` and arena
version 21 with 12 sections. The frozen deterministic first pass recovered
all five rules, with no source hints or adaptation. The accompanying source
was not read, and neither package code nor its arena was executed. First-pass
source, console output, inspect output, URL, revision and hashes are preserved
in `holdout-search/`.

This is one new independent diagnostic producer and one format-compatible
published fixture. It is **not a qualified deployment-database holdout**:
the exact compiler version is not established, and the pinned repository tree
contains no license file. No redistribution or native semantic acceptance is
claimed. Generalization remains **INCOMPLETE**, despite this limited 5/5 static
recovery observation. Publisher locations reviewed are linked in
`generalization.json`, including [APKiD](https://github.com/rednaga/APKiD/blob/master/apkid/rules.py),
[CAPEv2](https://github.com/kevoreilly/CAPEv2/tree/master/analyzer/windows/bin),
and [YARA Forge](https://github.com/YARAHQ/yara-forge/releases/tag/20261129).

## G. Research conclusion

Verified: the repaired database-backed regression baseline, fresh upstream and
isolation checks, complete ledger identity/correspondence, preserved artifacts,
and compiler-generated explanations of all five discrepancies.

Restricted: four finite directional repeat-language proofs and the single
ASCII/nocase fixed-literal optimization argument, plus the prior specifically
scoped proofs. The finite proofs enumerate complete supported program paths;
they do not enumerate all scanner environments.

Observed: the bounded native differential corpus and the deliberately divergent
literal-flag control. Runtime observations supplement, rather than replace,
the restricted proofs.

Inconclusive: arbitrary whole-artifact semantics, broad positive rule coverage,
all external/module combinations, resource-error equivalence and independent
unexposed generalization. Stronger acceptance needs a separately frozen
compatible public artifact, broader valid module inputs and external assignments,
and independently justified coverage of the remaining scanner-level assumptions.
