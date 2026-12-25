# Phase 22 — Verification integrity

Evidence date: 3 December 2026. Local research only; no publication, deployment, outreach, new training, or third-party native loading occurred in this phase. The manuscript is unpublished and not peer reviewed. Machine-readable evidence is under `build/phase22/`.

The corrected verifier separates structural correspondence from scanning-environment compatibility. The complete Mailstrix reclassification preserves the earlier bounded dispositions, independently confirms matching external defaults, and leaves whole-artifact semantic acceptance **INCONCLUSIVE**. A newly exposed difference in module-import sequences also blocks the aggregate environment claim. Fresh signed attestations validate both supported runtime images on the current project VM boot. Exploratory version-19 record inspection succeeds, but a production recovery backend and independent production generalization remain unsupported.

## A. Verifier correctness

### Freeze and root cause

Before implementation changes, `baseline/manifest.json` verified 593 Phase21 evidence files and 5,418 prior historical files, and froze 297 implementation files. Its SHA-256 is `86cdb13a766826875ce6ff120b607b46df2a3b55abc68ed6d1ee5ebcbd563979`. `baseline/implementation.tar.gz` and `baseline/paper-before-phase22.md` preserve the prior implementation and manuscript. No Git repository was available; claims use file hashes rather than an invented commit.

The historical rule comparator normalized external references to identifier/type but omitted the serialized value. Equal condition bytes could therefore receive `exact` despite different scan outcomes. This was a scope defect in interpreting rule-body evidence as artifact semantics, not evidence that all historical structural rows were wrong.

`scripts/phase22_external_controls.py` reproduces eight controlled counterexamples: string, integer, boolean and floating defaults under each pinned 4.5.2/4.5.8 compiler. Every pair has equal rule bodies and different default truth on an empty sample. Forty-eight paired CLI observations record all assignments and errors. The initial invalid boolean-source attempt is retained separately and excluded from the successful eight-pair denominator.

### Corrected comparison

`environment_compare.py` is standard-library-only and imports no decompiler parser, disassembler or IR. It transcribes the pinned v21 external, namespace and rule record layouts. It dereferences bounded string-pool references, validates required relocation entries, compares typed values/defined status and preserves exact floating representations. Aliased versus duplicated storage compares by content. Nonfinite floating values and unsupported serialized kinds remain unsupported; malformed or inaccessible values cannot compare equal.

The five default statuses are `EXTERNAL_DEFAULTS_EQUAL`, `EXTERNAL_DEFAULTS_DIFFER`, `EXTERNAL_TYPES_DIFFER`, `EXTERNAL_VALUES_UNAVAILABLE`, and `EXTERNAL_COMPARISON_UNSUPPORTED`. Explicit configurations distinguish engine identity, scanner flags, module configuration and typed overrides. Equal effective values under matching overrides do not retroactively make serialized defaults equal. A configuration declaration is not proof of how a native process ran.

`yaradec compare-artifacts LEFT RIGHT --left-config LEFT.json --right-config RIGHT.json --output result.json` emits `yaradec.artifact-claims/v2`. The output separates rule-body, condition, typed IR, pattern, rule references, namespace, imports, defaults, runtime configuration, restricted proofs and finite observations. It always leaves universal semantic acceptance inconclusive. Historical `compare_rules()` remains backward compatible, with its `exact` meaning explicitly limited to rule bodies. Layer A still shares primary parser/decoder definitions; only the new raw environment reader and existing selected-structure checker have the stated implementation separation.

### Typed runtime assignments and mutations

`scripts/phase22_external_scan.c` calls the explicitly typed public libyara override APIs. `typed-runtime-overrides.json` records 56 paired observations across both versions: defaults, matching positive/negative assignments, different assignments, one omitted assignment, wrong types and malformed numeric text. Empty and nonempty strings, zero/nonzero integers/floats and booleans are covered. All eight wrong-type cases return libyara error 48; malformed numeric input is rejected before scan. Every observation records side-specific assignments. No result claims agreement for arbitrary assignments.

Fourteen exact-version directed mutations cover module calls, constants, invalid branch targets, pattern flags, match offsets/lengths and rule references; the independently transcribed checker detects changes or rejects malformed code in all fourteen. Twenty-two additional directed tests cover defaults, types, undefined integer state, shared/duplicated string storage, missing relocations, invalid overrides, namespaces, global flags and scanner/module configuration. These are bounded sensitivity tests, not exhaustive mutation coverage or a universal verifier proof.

## B. Updated Mailstrix classification

`mailstrix/rule-claims-v2.jsonl` is freshly computed from all 16,093 original/candidate rule pairs, not copied from the old ledger. The input hashes remain:

- Original: `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700`.
- Frozen Phase19.2 candidate: `0f78d53c5407ac50b4e9dbac29f9bc3014f2bc60204eaebe565f9d4fd857622e`.

Raw comparison returns 16,076 normalized structural exact rows, seven supported greedy differences, five built-in restricted cases, and five raw structural discrepancies. Freshly rerun, independently raw-bound repeat/literal proofs classify the latter five. The final bounded counts remain **16,076 exact; seven normalized differences; nine restricted semantic proofs; one compiler optimization**. There are zero classification transitions from the historical final ledger and zero unclassified rows. Five raw representation differences remain; the binaries are not identical.

Typed IR comparison preserves kinds, values and argument order while removing only bytecode origin/provenance locations. It finds 16,091 equal shapes and two OP_OF set-order differences already covered by the restricted permutation classification. The initial comparison including locations is retained separately and is not presented as 16,093 semantic differences.

The independently decoded external values are equal: empty strings `filepath`, `filename`, `extension`, `filetype`, `file_type`, `owner`, and integer `VBA=0`. Namespaces and rule/global flags match. Effective externals and declared flags match for the recorded no-override configuration.

However, original and candidate import sequences have **379 versus 17,115 entries**. Both reference the same seven module names. The candidate imports all seven for each of 2,445 nonempty namespaces; multiplicity and order differ. No universal argument about module initialization, callbacks, configuration, cost or errors is supplied. The new aggregate environment result is therefore **not accepted**, even though the external-default component passes. This is a newly visible qualification, not a confirmed finite scan mismatch.

The five restricted proof rows bind back to the unchanged arena bytes and rerun the finite language/atom checks. Other restricted cases rerun their structural preconditions; their narrow model and the existing greedy inventory remain explicit dependencies. Shared pattern definitions and primary-parser dependence are disclosed.

Runtime evidence attached to every new row is labeled **HISTORICAL_PHASE20_1_ONLY**: 84 exact-4.5.2 paired samples, zero normalized mismatches/errors/warnings, three positive rules and fourteen rules with string hits. Raw arrays differ due to string indexes. Those scans used serialized defaults, no overrides, fast mode false and libyara timeout zero, with separate outer limits. They were not rerun on acquired Mailstrix binaries in Phase22. Whole-artifact semantic equivalence remains **INCONCLUSIVE**.

## C. Sandbox

### Dependency diagnosis and recovery

The VM was initially stopped and was booted using the existing project disk. No API, database or worker service was installed/running inside it. The older local health endpoint had been a loopback responder, as disclosed in the Phase19.1 report. Phase21's missing-endpoint failure did not establish that the real API or scanner was broken.

The existing project-owned Docker Compose API, PostgreSQL and object store on the host were healthy. The VM reaches its actual readiness endpoint at `http://10.0.2.2:8745/health/ready`. No unrelated service or database was changed, and no fake health responder was restored.

The new crash test compiles a benign fixture, confirms the running guest process is `exact-scanner`, injects SIGABRT and requires exit 134. It then executes a new paired scanner job and requires one agreeing sample with zero scan errors, alongside real API readiness before/after. This exercises scanner-job containment/recovery; it is not an API-queue lease-recovery experiment. Earlier attempts that did not reach the intended scanner state, used an unsuitable process observation, or omitted the older scanner's candidate argument remain failed evidence. They are not counted as passes.

### Fresh signed evidence

Both immutable images pass all twelve probes: host-path denial, credentials/tenant boundary, network egress, CPU, memory, process count, wall timeout, scanner crash/recovery, output limit, temporary cleanup, no false verification and concurrent isolation. Final signed records and reports are under `sandbox/final/signed-final-4.5.2/` and `signed-final-4.5.8/`.

The current binding records Linux `6.8.0-151-generic`, aarch64, Docker 29.1.3, cgroup v2/systemd and runsc `release-20261123.1`. Host ID is `e1f16e23da4b768a0047f60e0d6c5b531d948570dd69324b23403aa08854665b`. The runsc binary hash is `67efdf157c23e8410dc68601b7dcc048f2a30bf123dacb00e107228a174e076f`. The exact machine/boot identities and Docker identity are recorded in `host-identity-final.json`.

The 4.5.2 payload digest is `sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270`; the 4.5.8 payload's exact digest is in its signed record. Runtime versions/commits come from the successful exact-scanner response, rather than a hardcoded 4.5.8 label. Every probe resolves the requested image to an immutable digest before execution.

Policy digest remains `0abbddb8c40e0ffb0719c287ad339165e9093855c2317c7c74288481fca79738`. The revised suite hash is `585aa17b73da2e95bf1f9c36931f4bb6d77c10a9b465dbc5cead8b52e8ffc1ee`. The existing public-key hash is `cf668ece287239fc9126e88aa21fcf2d058cc9dda41a1d5354676ab1a740a5e9`.

User authorization explicitly covers signing for this existing VM. New evidence-local trust records verify the same Docker identity, runtime binary and public key as the previously authorized VM, then authorize only its current boot-derived host ID and revised suite digest. Old trust/signatures are preserved. The private key stays inside `/etc/yaradec/` on the VM; it is neither read into evidence nor exported.

Both signatures pass `trusted_attestation()` under the current binding. Wrong boot and wrong runtime are rejected; the old attestation still fails `SIGNING_KEY_HOST_UNTRUSTED`. Existing expiry and revocation policy are retained. Both records expire no later than the existing signing-key expiry, **4 December 2026, 22:02:11 UTC**. The VM is left running to preserve this boot's attestation. Reboot, expiry, image/runtime/policy change or revocation must fail closed. Portable signature replay does not authorize another machine.

## D. Independent artifacts

### Version-19 feasibility

`legacy/source-manifest.json` pins first-party source revisions and hashes. Inspected 4.2.0, 4.2.1, 4.2.2 and 4.2.3 headers emit arena version 19. Inspected 4.0.0, 4.1.0, 4.3.0 and 4.4.0 emit 17, 18, 20 and 21 respectively. These release observations do not identify the producer of a particular file.

`legacy/feasibility.json` specifies the packed six-byte header, twelve 12-byte section descriptors, 8-byte relocation references, 48-byte v19 rule records, 56-byte strings, 24-byte externals and 16-byte namespaces. The rule identifier/namespace fields are at offsets 8/40, not v21's 16/48. The condition VM changes seventeen numeric assignments relative to 4.5.2; five later operations are absent. Two later negated-literal pattern operations are also absent. Header similarity does not license reuse of current record offsets or opcode widths.

Pinned YARA 4.2.0 commit `136794355c51242b595af42309a234846d534e8b` builds a controlled two-rule fixture and a C sizeof/offsetof oracle, which corroborate the separate layout. Its upstream suite passes 14/15; `test_process_scan` fails an assertion in this container. That failure is preserved and not skipped or reclassified. This diagnostic compiler is not presented as a fully qualified legacy oracle.

The isolated research reader bounds files to 64 MiB and relocation entries to two million, checks sections/references/record strides and summary counts, and never native-loads input. It reads all eight PackGenome files: **11,247 rule instances and 33,747 strings**. The measured aggregate static pass took approximately 0.084 seconds on this host; this is not an estimate of complete recovery cost. Four malformed controls reject, and the controlled fixture has the expected counts. Production v21 parsing continues to reject v19.

All eight acquisition records retain publisher URLs, revision, Git blob and SHA-256, size, header, README environment declaration, licensing and restrictions. Their introduction is the publisher's 19 October 2023 commit. They are independently published compiled artifacts from **one publisher**, not eight independent producers. README YARA 4.2.0 does not establish the exact compiler/build for each binary. Repository BSD-3-Clause does not independently clear all third-party rule attribution; no rule database is redistributed.

Gate decision: retain static research inspection, defer a production v19 recovery backend. Exact producer provenance and a qualified version-specific VM/IR/rendering oracle are missing. No typed IR recovery, source rendering, exact recovered-source compilation or native behavioral acceptance is claimed for this cohort. All eight frozen first-pass failures remain failures; this adaptation is separately labeled. There is no forced reinterpretation through v21.

### Fixture attribution

The request conflated two files. **YaraVM** is 7,501 bytes and five rules, SHA-256 `a382bc16a818e2564581606cb8a5deb8ac12bead0b3eb86acc1763533e79ee45`. Its initial commit is `3b4e357faf65097b0f7b444cc0199398c81e5253` (31 December 2024). Exact compiler/build instructions and an explicit license grant remain unestablished.

**Velociraptor** is 6,048 bytes and one rule, SHA-256 `bb760c772d2b41c0103b848b5594d0110479d310bc80738e49e9a5546eaec793`. Its introducing commit `d0c7c96aa8d3f4b48a57b609d83cdd4af4c0e0c8` (9 March 2024) adds compiled-rule tests and states a YARA 4.5.0 upgrade. The repository test expects `Hit/$A` matching `secret` at offset ten. This supports a plausible compiler candidate and intended test behavior, not an independently verified per-file compiler recipe. Repository licensing is AGPL-3.0; no redistribution is performed.

Both files remain useful independent diagnostic fixtures and exploratory evidence. Neither is promoted to a production holdout. Phase21's nine new files came from two publishers; Phase22 adds no new binary acquisition. Qualified independent production holdouts remain zero.

## E. Local model

### Validation and protocol

The Phase16 weights and all historical training/evaluation logs are preserved. Historical `schema_valid` meant a parsed JSON object, and explanation acceptance checked condition copying, null attribution and a string summary. These old metrics are not rewritten as semantic correctness. Historical repair test negatives remain zero, and checkpoint selection used exposed test output.

The new diagnostic has a closed typed proposal schema and separate gates for JSON, schema, node types, fields, reference typing, protected symbols, constants, operator, exact compiler validity, structure, bounded semantics and abstention. Fifteen tests exercise malformed objects, invented kinds, extra/missing fields, wrong types/symbols/constants/operators and unjustified guesses.

Before inference, `model/protocol.json` freezes twelve validation and thirty-two intended held-out synthetic controls: eight negative categories, three examples each, plus eight positives. Generation uses the existing local base and adapter, temperature zero, 256 tokens and a six-GiB MLX memory limit. No training, prompt tuning, model selection, remote inference or validation generation occurs.

The score-time disjointness assertion discovered one duplicate missing-constant prompt. `split-overlap-audit.json` excludes `p22-heldout-005` before any metrics are emitted, leaving **31 scored cases: 23 negatives and eight positives**. Original frozen data and all 64 raw generations are retained. This is a disclosed post-freeze exclusion; the original intended split was not perfectly disjoint. A non-string-operator rejection guard was also added to the validator before scoring, without changing prompts, labels, weights or generation. Same families across splits and the small artificial language limit any leakage-resistance claim.

### Outcomes

Strict scoring gives base **0/31 parseable JSON and 0/31 correct schema**, and adapter **0/31 and 0/31**. Neither has an accepted repair or a demonstrably correct typed abstention. Invalid output is unscorable as a proposal, not a successful abstention or proof that the model made no guess. Base output is fenced Markdown; adapter output is incomplete/repetitive at the cap. This new contract differs from the adapter's historical task vocabulary, so failure does not erase earlier measured localized-repair results.

The deterministic baseline and constrained-schema baseline each produce **23 correct abstentions, eight accepted positives, zero incorrect abstentions and zero false acceptances**. Eight distinct positive proposals compile under exact 4.5.8 and match reference CODE bytes. The constrained baseline is deterministic enumeration of six supported operators under supplied constraints, not constrained LLM decoding. These constraints already determine the positive answer; neither baseline demonstrates new reconstruction of missing information.

A separately labeled post-hoc diagnostic removes only one complete Markdown fence. The base then yields 31 schema-valid objects, **three correct abstentions, twenty unsupported confident guesses, eight accepted positives and zero false acceptances**. All twenty negative guesses fail the acceptance gate. The adapter remains schema-invalid. Secondary results do not replace primary scores. Natural-language reason factuality is unscored; bounded semantic acceptance covers only identity of the supported integer comparison. No incremental complete decompilation or new training is justified.

## F. Research and replication

`docs/PAPER_DRAFT.md` now distinguishes corrected default comparison, unresolved import-sequence compatibility, fresh static reclassification, historical runtime observations, fresh boot-bound isolation, exploratory legacy records and strict versus secondary model results. `claim-evidence-map.json` audits C01–C39 with wording, method, hashes, compiler/runtime, assumptions, counterexamples and disposition. Historical maps remain unchanged.

The unpublished replication kit includes current implementation, benign source/compiled controls, default/environment comparisons, namespace checks, mutation controls, saved model-output/schema/abstention replay, and public signed-attestation validation. Exact compiler mode recompiles benign rules and repeats finite runtime/default counterexamples. Attestation replay checks signed bytes and tampering; it explicitly does not authorize the reproducer's host. It contains no third-party rule databases, model weights, credentials or private keys. Publisher URLs/hashes and acquisition procedures are supplied separately.

`package-check.json` records passing deterministic ZIP/wheel rebuilds, clean installation, installed CLI checking and both static/exact reproduction. Two independently built ZIPs and two wheels are byte-identical. The first package attempt exposed stale generated egg-info metadata; it is preserved as a failed attempt, and generated metadata is excluded from the corrected source bundle. Full raw-model inference still requires the separately available local base/adapter; saved-output replay is not claimed as unaffiliated model replication. Base OS/apt image reconstruction remains incompletely pinned. The repository still lacks a top-level license notice despite MIT metadata; publication requires owner/license review. No package is published.

### Engineering checks

Observed regression outcomes: **262 pytest tests pass**, including nine PostgreSQL integration tests in an isolated disposable UTF-8 PostgreSQL 18 cluster; no tests skip. One dependency deprecation warning remains. Ruff over `src tests scripts` passes; mypy checks 78 source files successfully. The old intentional post-bootstrap imports in `phase17_scale.py` receive explicit lint annotations only, with no execution change. Exact 4.5.2 and 4.5.8 upstream suites pass **17/17 and 19/19**, with no skips/failures. Legacy 4.2.0's separate 14/15 result remains a limitation.

Commands and output are retained in the evidence scripts/logs. Principal reruns are:

```sh
.venv/bin/ruff check src tests scripts
.venv/bin/mypy
PYTHONPATH=.:src .venv/bin/python scripts/phase22_mailstrix.py
PYTHONPATH=src .venv/bin/python scripts/phase22_mutations.py
PYTHONPATH=src .venv/bin/python scripts/phase22_typed_overrides.py
PYTHONPATH=src .venv/bin/python scripts/phase22_model_score.py
```

The database regression runner is `scripts.phase20_1_regression.main()` with `OUT` explicitly overridden to `build/phase22/regression`; its old default must not be used for a new phase. Upstream commands and VM signing/verification commands are recorded under Phase22. Frozen model benchmark/inference scripts refuse overwrite. Re-running live attestation requires current authorized VM trust, not a portable historical signature.

## G. Separate readiness decisions

1. **Deterministic decompiler:** supported research use for tested 4.5.2/4.5.8 and documented constructs; Mailstrix rendering/compilation complete after adaptation. No universal format or untouched-generalization claim.
2. **Verifier integrity:** materially strengthened, scoped and fail-closed for unavailable globals; selected mutations pass. Whole-artifact semantic acceptance remains inconclusive, including unresolved import behavior.
3. **Exact runtime isolation:** accepted for the two signed images on the recorded current VM boot until expiry/revocation/change. Not transferable or perpetual.
4. **Independent format support:** exploratory v19 static records only; production v19 recovery unsupported. No unsupported native evaluation.
5. **Independent generalization:** not established; zero qualified untouched production holdouts. Eight files from one publisher do not change that conclusion.
6. **Trained model capability:** historical controlled repair exists, but the new strict contract fails; no reliable new abstention, complete recovery or incremental deterministic benefit. No training initiated.
7. **Research publication:** evidence and limitations are substantially more reviewable; still unpublished, unreviewed, without unaffiliated replication or cleared release notices/rights. Not an approved public release.
8. **Hosted private beta:** not ready/authorized. Current isolation evidence does not supply participant authorization, operator/deployment approval, TLS/PKI, incident contacts or independent human evaluation. Existing local services remain private.

Historical artifact preservation and intentional implementation changes are itemized in `preservation-verification.json`; the Phase22 evidence manifest binds the final deliverables.
