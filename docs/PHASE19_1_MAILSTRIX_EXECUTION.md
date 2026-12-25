# Phase 19.1 — Mailstrix compilation and verification

This record covers the first submission of the recovered Mailstrix source to
exact YARA 4.5.2, the structural comparison of that output with the original
arena, and a finite native scan. Phase 19's blocked conclusion stays in
`docs/PHASE19_EXACT_VALIDATION.md`. The frozen source bundle and the first-pass
JSON were not rewritten.

## Security

The preserved Ubuntu 24.04 ARM64 VM was started from
`build/phase13/yaradec-runsc-vm.qcow2`. This boot is Linux 6.8.0-147-generic,
aarch64, machine-id `4a3b37a181174391b61618a8daeec7da`, boot id
`4e3a9002-b393-459f-9480-3e92f66f58e3`. Host id
`d539a165ce5ffdf64ce251a57b1444842f85f32e86d11e7a86459d954b62181a`.
MemTotal is 8,108,340 kB. Docker is 29.1.3, cgroup driver systemd, cgroup v2,
daemon id `278256fb-2444-4852-9fea-e71119661caa`. The Docker runtime map
contains `runc` and `/usr/bin/runsc`. `runsc version` is
`release-20261123.1`, spec 1.2.1. The `runsc` binary SHA-256 is
`67efdf157c23e8410dc68601b7dcc048f2a30bf123dacb00e107228a174e076f`.

Mailstrix ran with `--runtime=runsc`. That is the gVisor runtime, not `runc`.

The execution image is `yaradec-native-sandbox:4.5.2-phase19`, digest
`sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270`.
It was built from the Phase 19 compiler image
`yaradec-yara:4.5.2`
`sha256:b5d0493ef09a3e303a983ae187e12ea152c32448f2a2ce620304d5c51e09611d`,
YARA commit `688268d83983a0d61bb68ef3d8dfd28102b7d1b4`. Inside the sandbox,
`yara` and `yarac` print 4.5.2. The image digest above is the one named by
the attestation. The earlier compiler-image digest is the base image, not the
attested payload.

The isolation suite `phase13-isolation-v1`
(`c5e538b9f65abcd0b7252a9254e92d980a0371561c3c1a387bce44ba07081ad1`)
was run against that payload image. All 12 probes passed:
`prohibited_host_path`, `credentials_and_other_tenant`, `network_egress`,
`cpu_limit`, `memory_limit`, `process_limit`, `wall_timeout`,
`scanner_crash_containment`, `output_limit`, `temporary_cleanup`,
`no_false_verification`, `concurrent_job_isolation`. The report is
`build/phase19/isolation/isolation-report.json`, SHA-256
`f70caf4de32d1e2c414d303f1ec81ad88230041604296f3b5c024ce9cdf655f7`.
`scanner_crash_containment` checks `http://127.0.0.1:8745/health/live`.
That probe was a loopback responder, not the production API. Policy digest
`0abbddb8c40e0ffb0719c287ad339165e9093855c2317c7c74288481fca79738`.

The signed attestation is `build/phase19/attestation/attestation.json`.
The signature file is 64 bytes. OpenSSL `pkeyutl -verify -rawin` accepted it
against public key SHA-256
`cf668ece287239fc9126e88aa21fcf2d058cc9dda41a1d5354676ab1a740a5e9`.
`trusted_attestation()` accepted the same record on the VM against
`build/phase19/attestation/validation-trust.json`, which lists this boot's
host id and the previous boot's host id. The private key stayed at
`/etc/yaradec/attestation-signing-key.pem` on the VM. It was not copied.
The attestation expires `2026-12-04T22:02:11.906317+00:00`, which is the
signing-key expiry. The Phase 14 trust file was not modified. A Mac-side
`host_binding()` check does not apply to this VM boot.

The Mailstrix container mounted only the staged input directory read-only
and the output directory. Network was `none`. The root filesystem was
read-only. Capabilities were dropped. The process uid was 10001. No home
directory, signing key, SSH key, or service credential was mounted.

## Compilation

Source is the frozen Phase 18 bundle. Manifest SHA-256
`966732c3f5256d46e4aacaf0b6900432ccc9d67d59905f9582d293a26510d3de`.
2,445 files, 23,220,268 bytes. Each file was passed to
`yr_compiler_add_file` with its manifest namespace. Namespaces were not
flattened. The 62 namespace records that contain no rules were not submitted
and no empty rules were invented.

Compile-time externals were the serialized slots: empty strings
`filepath`, `filename`, `extension`, `filetype`, `file_type`, and `owner`,
and integer `VBA = 0`. These are the values stored in the arena, not a
recovered scan-time environment.

| Stage | Submitted | Rules compiled | Exit | Wall time | Output |
|---|---:|---:|---:|---:|---|
| A, four namespaces | 4 files | 32 | 0 | 246 ms | 112,523 bytes |
| C, first 500 manifest lines | 500 files | 2,263 | 0 | 3,055 ms | 5,761,087 bytes |
| D, full bundle | 2,445 files | 16,093 | 0 | 8,081 ms | 54,091,971 bytes |

Stage A used the namespaces
`sigbase-yara_mixed_ext_vars.yar`,
`yaraify-HUNT_ICS_S7_HostManip_Nov2026.yar`,
`yaraify-HUNT_ICS_SCADA_KillList_Nov2026.yar`, and
`cape-Obfuscar.yar`.
There was no separate campaign of 2,445 container starts. Stage D's per-file
log has 2,445 `result=0` lines and zero nonzero `yr_compiler_add_file`
results.

Stage D output SHA-256
`4f480bddba04fdf57c2e6d82ec75f894d9e3101ecc8df4ed03bf8a48af2ddb5e`,
copied to `build/phase19/recompiled/stage-d.yarc`. The same hash was
measured on the VM and on the Mac. Limits for stage D were 6 GiB memory,
6 GiB swap, 4 CPUs, 512 pids, `runsc`, network none, read-only root.
OOMKilled was false. The highest `docker stats` sample was 344.3 MiB.
A cgroup `memory.peak` reading was not obtained, so 344.3 MiB is a sample,
not a peak.

Twelve diagnostics were warnings (`level=1`). Zero were errors.

| Namespace | Rule | Line | Warning |
|---|---|---:|---|
| `cape-Guloader.yar` | `Guloader` | 20 | `$antihook` may slow down scanning |
| `didier-contains_vbe_file.yara` | `Contains_VBE_File` | 16 | `$vbe` contains `.*`, `.+`, or `.{x,}` |
| `didier-maldoc.yara` | `maldoc_indirect_function_call_2` | 60 | `$a` may slow down scanning |
| `didier-maldoc.yara` | `maldoc_indirect_function_call_3` | 70 | `$a` may slow down scanning |
| `yaraify-ISO_LNK_JS_CMD_DLL.yar` | `ISO_LNK_JS_CMD_DLL` | 21 | `$lnk_header` may slow down scanning |
| `yaraify-ISO_LNK_JS_CMD_DLL.yar` | `ISO_LNK_JS_CMD_DLL` | 22 | `$minimized_inactive` may slow down scanning |
| `yaraify-LATAMHotel_Obfuscated_BAT.yar` | `LATAMHotel_Obfuscated_BAT` | 26 | `$y` may slow down scanning |
| `yaraify-LATAMHotel_Obfuscated_BAT.yar` | `LATAMHotel_Obfuscated_BAT` | 27 | `$z` may slow down scanning |
| `yaraify-PHP_SelfReading_Zlib_Eval_Hunting.yar` | `PHP_SelfReading_Zlib_Eval_Hunting` | 30 | `$tail` may slow down scanning |
| `yaraify-SocGholish_Obfuscated.yar` | `SocGholish_Obfuscated` | 25 | `$x` may slow down scanning |
| `yaraify-SocGholish_Obfuscated.yar` | `SocGholish_Obfuscated` | 26 | `$y` may slow down scanning |
| `yaraify-SocGholish_Obfuscated.yar` | `SocGholish_Obfuscated` | 27 | `$z` may slow down scanning |

No decompiler edit was required to make this bundle compile. The dot-all
printer change below was made after the compile, from the structural diff.
The frozen bundle was not regenerated, and `stage-d.yarc` does not include it.

## Structure

Comparison used the project parser and disassembler. Neither arena was loaded
with libyara on the Mac. Counts are in
`build/phase19/structure-compare.json` and
`build/phase19/structure-classification.json`. The compare script took 68.4 s.

| Property | Result |
|---|---|
| Original bytes / SHA-256 | 53,811,513 / `f4a8624adcff972e6695672196d3c58c78595527685ea22e5a27402234522700` |
| Candidate bytes / SHA-256 | 54,091,971 / `4f480bddba04fdf57c2e6d82ec75f894d9e3101ecc8df4ed03bf8a48af2ddb5e` |
| Byte-identical | no |
| Rules by namespace and identifier | 16,093 on both sides, none missing |
| Namespace records | 2,507 original, 2,445 candidate |
| Namespaces only in the original | 62, the records that contain no rules |
| Namespaces only in the candidate | 0 |
| External names and types | the same seven: six strings and integer `VBA` |
| `OP_PUSH_RULE` bindings | 140 and 140, equal as namespace/identifier pairs |

Condition opcode sequences are equal for 13,639 rules. Another 2,452 differ
only by a trailing run of `OP_IMPORT`, which the linear disassembler attaches
to the current rule. Two rules still differ after that suffix is removed:

- `yaraify-yarahub_win_stealc_bytecodes_oct_2023.yar` /
  `yarahub_win_stealc_bytecodes_oct_2023`: the candidate has one extra
  `OP_HALT`.
- `xlm_macrosheet.yara` / `XLM_Emulator_Deep_Exec`: the original has one extra
  `OP_HALT`.

Ten rules differ in string flags. Sixteen strings have `GREEDY_REGEXP`
(`0x10000`) on the original only. Two strings have `DOT_ALL` (`0x20000`) on
the original only. Lengths in those records match. Several of the greedy
mismatches are rendered regexes with no quantifier, so the recompiled string
is not marked greedy. That family is not yet reduced to one incorrect IR node.
No source file in the frozen bundle was edited to hide it.

`DOT_ALL` is the regex `s` flag. `render_pattern_ir` now appends `s` when
that bit is set. Exact 4.5.2 `yarac` compiled `rule R { strings: $a = /a.b/s condition: $a }`
under the attested image. The project parser reads flag `0x21229` on that
output, the dot-all bit is set, and recovery prints `/a.b/s`. The same fixture
also recovers as `/a.b/s` from yara-python 4.5.4. The Mailstrix bundle was
compiled before this change, so the two original dot-all strings remain a
mismatch in `stage-d.yarc`.

The 62 empty namespace records are an artifact-metadata difference. They were
not given dummy rules.

## Runtime

`exact-scanner` in the attested image loaded the original arena and
`stage-d.yarc`. Both runs used the same defines. Samples were a 20-byte
literal taken from `anyrun-Adwind.yar` / `Adwind_Hunt` / `$s1`, that buffer
with the last byte flipped, and 32 zero bytes. The literal bytes are not
copied here.

| Assignment | Wall time | Raw JSON equal | Semantic diffs | Errors |
|---|---:|---|---:|---:|
| Empty strings, `VBA=0` | 13,994 ms | no | 0 | 0 |
| `filepath=probe`, `filename=probe`, `extension=bin`, `filetype=text`, `file_type=text`, `owner=nobody`, `VBA=1` | 15,084 ms | no | 0 | 0 |

Raw JSON inequality is the compiler-assigned string index. After that field
is removed, rule identity, privacy, match decisions, string identifiers, and
occurrences agree on all three samples for both assignments. Occurrence
counts are 12, 6, and 0. The only rule whose condition matched is
`yaraforge-yara-rules-full.yar` / `ESET_Not_Ms_PRIVATE`, with no string
occurrences, on every sample under both assignments. The varied externals
did not change the decision set on these three files.

Limits were 6 GiB memory, 6 GiB swap, 4 CPUs, 256 pids, network none,
read-only root, `runsc`. OOMKilled was false. The raw comparison JSON is
about 150 MB per run and was left on the VM. The summary is
`build/phase19/runtime-summary.json`.

This is finite agreement on three directed samples and two external
assignments. It is not whole-scanner equivalence. The scanner's
`formal_equivalence` field stays false.

## Performance

| Step | Measured time | Memory observation | Limit |
|---|---:|---|---|
| Stage D compile, including container start | 8,081 ms | highest stats sample 344.3 MiB | 6 GiB, 4 CPUs, 512 pids |
| Structural compare on the Mac | 68.4 s | not sampled | host Python |
| Default-external scan, including container start | 13,994 ms | OOM false | 6 GiB, 4 CPUs, 256 pids |
| Varied-external scan, including container start | 15,084 ms | OOM false | 6 GiB, 4 CPUs, 256 pids |

No resource-limit kill occurred. A separate sandbox-startup sample was not
taken. The compile and scan times include container creation. No cgroup
`memory.peak` value was read.

## Tests

| Check | Result |
|---|---|
| pytest `tests`, `YARADEC_TEST_DSN` on `127.0.0.1:55432` | 193 passed, 1 Starlette deprecation warning, 5.91 s |
| ruff `src`, `tests`, `scripts/phase19_structure_compare.py`, `scripts/phase19_static_audit.py` | clean |
| mypy `src` | clean, 74 files |
| Isolation suite on the 4.5.2 payload image | 12 passed |
| Namespace `OP_PUSH_RULE` bindings | equal, 140 |
| Mailstrix `yr_compiler_add_file` | 2,445 results of 0 |
| Exact 4.5.2 `yarac` dot-all fixture | exit 0, flag bit `0x20000` set |
| YARA 4.5.2 upstream `make check` | not re-run; Phase 19 recorded 17 passed |
| 4.5.8 image rebuild | not run |
| Model training | not run |

The new tests in that pytest count are the pinned 4.5.2 attestation identity
and the dot-all reprint. PostgreSQL integration ran. Skipped tests: none in
this pytest invocation.

## Acceptance

| Level | Mailstrix |
|---|---|
| `SOURCE_RENDERED` | Yes. Frozen bundle, 16,093 rules, 2,445 files, manifest `966732c3f5256d46e4aacaf0b6900432ccc9d67d59905f9582d293a26510d3de`. |
| `EXACT_COMPILED` | Yes for those 16,093 rules. YARA 4.5.2 commit `688268d83983a0d61bb68ef3d8dfd28102b7d1b4`, image `sha256:b271f339c05038b34e022cb6fae03aaa40334cff20be23e268774d30bba2c270`, attestation `build/phase19/attestation/attestation.json`. Output `4f480bddba04fdf57c2e6d82ec75f894d9e3101ecc8df4ed03bf8a48af2ddb5e`. The 62 empty namespace records were not compiled. |
| `STRUCTURALLY_VERIFIED` | No. Rule identity, external types, and rule-reference bindings match. Arena bytes do not. Two condition streams differ by `OP_HALT`. Ten rules differ in `GREEDY_REGEXP` or `DOT_ALL`. |
| `RUNTIME_VERIFIED` | No as a whole-ruleset claim. The three samples and two external assignments agree on decisions and occurrences after string indexes are ignored. |
| `RESTRICTED_PROOF_VERIFIED` | No. |
| `FULL_ARTIFACT_ACCEPTED` | No. |

No successor model was trained. The compile produced zero errors. The
remaining flag and halt differences are preserved compiler evidence, not a
training set.

Phase 19.2 kept this candidate and continued from it. The halt difference is
the compiler trailer, the dot-all flags were corrected in a new artifact, and
the 16 greedy flags remain. That record is
`docs/PHASE19_2_SEMANTIC_VALIDATION.md`.
