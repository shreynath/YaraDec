# Measured performance

## Phase 12 controlled workload matrix

On 2026-11-26, the Apple arm64 development host ran five cold, direct controlled
stages with no result reuse: 100 supported version-21 artifacts at 1,372.79/s,
100 unsupported-version controls at 95,838.96/s, 100 non-YARA controls at
142,323.43/s, 100 authorized embedded controls at 1,434.37/s, and a 400-item
mixed stage at 3,330.84/s. The mixed outcome was exactly 200 supported, 100
unsupported and 100 absent. The machine-readable record includes p50/p95/p99,
CPU, RSS and I/O observations in `build/phase12/workload-matrix/report.json`.

Every input in this matrix is Class C or a negative control. Independently
acquired artifacts, concurrent independent users, and native `runsc` verification
all remain `NOT_RUN`; these numbers therefore do not establish real-artifact or
private-beta capacity.

## Phase 11 cold unique-artifact benchmark

On 2026-11-24, the 14-logical-CPU Apple Silicon host processed 10,000 distinct
SHA-256 controlled YARA 4.5.4 compiler outputs through empty stores. The first 100
files already existed from the smoke run; the other 9,900 were newly compiled.
All 10,000 were distinct, all reconstructed, no cache hit occurred, and the engine
fingerprint was unchanged before and after the run. These are project-generated
simple rules, not independently acquired production artifacts.

- Direct in-process stages: 1,527.90 inputs/s, zero failures, peak process RSS
  88.2 MB. Median read/hash, identification, extraction/CAS, decompilation and
  result-storage times were 0.024, 0.040, 0.171, 0.151 and 0.173 ms respectively.
- Two-worker full supervised run: 10,000 inputs in 552.72 s, or 18.09 inputs/s;
  p50/p95/p99 per-item worker durations were 120.23/124.40/127.09 ms, with peak
  worker RSS 24.7 MB.
- Cold 250-item scaling runs: 9.91/s at one worker, 21.19/s at two, 37.97/s at
  four, and 65.42/s at eight. Sixteen was not run because the host has 14 logical
  CPUs and the runner safety cap is eight.
- A trusted `runc` control compiled 100/100 recovered sources with pinned YARA
  4.5.8 in 0.543 s. This measures compilation only and is not gVisor isolation or
  complete native verification throughput.
- The authenticated HTTPS service uploaded 1,000 unique files at 157.19/s and
  completed them with two workers at 8.66 jobs/s. Batch-submit p50/p95/p99 was
  0.249/0.272/0.272 s. End-to-end completion-from-stage-start was
  57.83/109.42/113.81 s because the percentiles describe completion position in
  the 1,000-job queue, not individual service time. Zero jobs failed and all 1,000
  artifacts were deleted through the tenant endpoint afterward.

The capacity model is therefore dominated by fresh worker-process startup and
supervision for these tiny artifacts: approximately 0.12 s of supervised service
time versus 0.00015 s median decompilation. A single recovery worker sustained
9.91/s; observed eight-worker efficiency was about 82.5% of linear. Database/API
orchestration reduced the two-worker deployed rate to 8.66/s, so admission and
polling also become visible at large queue depth. New infrastructure is not
justified before process/supervisor batching and measurements on realistic
independent artifacts. Complete native runtime capacity is unmeasured because an
attested `runsc` host was unavailable.

Machine-readable evidence is in `build/phase11/cold-benchmark/report.json` and
`build/phase11/cold-unique-api-load.json`.

Measurements were executed on the Apple arm64 development machine: 14 logical
CPUs, 24 GiB memory, Python 3.13.5, Docker Desktop Linux containers. This is a
shared development host, not an isolated benchmark appliance. Some staged load
runs overlap service tests; timings describe these actual runs. No figures below
include production native verification, which is disabled.

## Unique-artifact reconstruction and caching

The fixed-engine run processed 974 distinct compiled files from the existing
Phase 9 source-derived holdout corpus. All 974 reconstructed. This is not the
separate independently acquired binary cohort.

With two workers, cold reconstruction took 46.910 seconds: **20.76 files/s**.
Per-item service latency p50/p95/p99 was **64.29/124.29/288.67 ms**. Maximum observed
worker RSS was **112.31 MiB**. Warm reuse took 2.624 seconds: **371.23 files/s**,
with 974 cache hits and lookup p50/p95/p99 **4.84/6.04/11.54 ms**. Cache durations
measure lookup, not the original computation. Evidence: `final-bench-974-2/report.json`.

A fixed 100-file subset measured 5.85, 14.87 and 16.07 files/s with 1, 4 and 8
workers respectively. Peak worker RSS was below 114 MiB. Its long-tail files make
that subset's throughput incomparable to the full 974-file average. Eight workers
is the maximum tested local concurrency. The default remains two workers to keep
conservative per-process budgets and substantial host memory headroom. No linear
scaling or multi-host efficiency is implied.

## Repeated submission stages

The 1,000-submission cold run used **one unique artifact**, forced recomputation,
and finished in 190.790 seconds (5.24/s); content locking serializes identical
computations. The warm pass finished in 9.514 seconds (105.11/s), all cache hits.
The 10,000-submission warm stage finished in 91.673 seconds (109.08/s), also one
unique artifact and all cache hits. Lookup p50/p95/p99 was 17.31/19.49/21.28 ms.

The 100,000-submission warm stage finished in **837.163 seconds (119.45/s)**,
with all 100,000 cache hits and p50/p95/p99 **15.64/18.23/20.16 ms**. It used
one unique artifact and two coordinators. No million-input run was executed.
Repeated submissions demonstrate bounded batch coordination and cache retrieval,
not additional unique successful decompilations.
All final benchmark records require `engine_unchanged: true`; earlier exploratory
runs whose source changed are excluded from headline results.

## Actual HTTP and durable queue load

Two Compose workers processed one repeated laboratory artifact. There were 100
uploads (863,000 aggregate bytes) in 0.558 seconds, **179.29 uploads/s**. The 100-job
stage took 12.740 seconds (7.85 jobs/s), and the 1,000-job stage took 121.669 seconds
(**8.22 jobs/s**). All jobs completed; three actual result payloads per stage were
sampled and required complete reconstruction. These jobs are not 1,100 unique
artifacts. Upload rate benefits from duplicate storage and is not bulk S3 bandwidth.

For the 1,000-job stage, completion from stage start p50/p95/p99 was
62.45/115.40/120.38 seconds. This includes queue waiting and batch submission;
it is not isolated worker service time or a separately measured queue-only latency.
Batch-request p50/p95/p99 was 241.27/254.04/254.04 ms.

With four concurrent clients, 10,000 status reads completed in 53.762 seconds,
**186.00 requests/s**, with p50/p95/p99 **19.03/40.18/49.15 ms**. The local tenant's
rate/pending limits were temporarily raised by the test administrator and restored
afterward. Evidence: `api-load.json` and `scripts/phase10_api_load.py`.

## Separate stages and mixed containers

Ten repetitions per controlled case measured pure Python discovery independently
from recovery and CAS writes. Standalone discovery p50 was 0.192 ms; ZIP/GZIP nested
discovery 0.298 ms; a 16 MiB parent ZIP containing one 8,630-byte arena 27.35 ms.
Respective reconstruction p50 was 8.54, 8.59 and 8.79 ms. File CAS write/reuse p50
was below 0.1 ms. These small direct-call measurements omit process startup and
are not interchangeable with supervised service throughput. CPU and wall seconds
for each stage are retained in `stage-bench/report.json`.

A separate cold supervised mixed batch processed 100 submissions across six parent
files in 5.053 seconds (**19.79/s**): 51 supported, 17 absent, 16 unsupported
containers, 16 ambiguous boundaries. Its p50/p95/p99 was 117.18/140.77/193.31 ms,
with maximum worker RSS 55.86 MiB. All three positive parent shapes share one
compiled payload. An ambiguity rejection is expected behavior, not a recovery failure.

The detector also processed 1,740 negative controls without any supported-artifact
false positives; detailed provenance and limitations are in REAL_WORLD_EVALUATION.md.

## Measurement gaps

Exact verification throughput and long-running untrusted native jobs were not
measured because the sandbox gate is closed. Isolated queue latency, sustained
S3 bandwidth, complete per-stage worker utilization, multi-host pool efficiency,
huge arenas near the 32 MiB ceiling, million-input runs and production saturation
remain unmeasured. Stage process CPU seconds are not a distributed utilization
profile. No production capacity tier is advertised from these workstation results.

Evidence lives under `build/phase10/`; the benchmark harnesses are included in the
source release. Full historical corpora are not bundled into the package.
