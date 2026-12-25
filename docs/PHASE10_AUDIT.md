# Phase 10 baseline audit

The initial workspace had no Git metadata. Before editing, a local source archive
and SHA-256 manifest were created at `build/phase10/phase9-source.tar.gz` and
`phase9-freeze.json`. Frozen benchmark/release evidence was separately hashed.
No repository was initialized, published or pushed.

The baseline package contained 44 typed Python modules and the established parser,
structure decoder, disassembler, CFG/symbolic recovery, pattern graph/inverse
reconstruction, canonical printer, exact native oracle and independent structural
checker. Existing `pipeline.recover_bytes` already accepted arbitrary standalone
compiled file bytes and returned rule outcomes, disassembly and empty-artifact
classification. It loaded no input through libyara. Reuse, not replacement, was
the appropriate production boundary.

Original limits were 32 MiB/file, 100,000 condition instructions, 1,000,000
relocations, 1,000,000-byte C strings and pattern bytes. Research CLI paths read
whole files and lacked a service-level process supervisor, durable tenant jobs,
archive/container intake, API or production storage. Single-file source printing
rejected non-default namespaces; production bundles now preserve those namespaces
without altering the core printer's semantics.

Initial test execution: 77 passed, two skipped while Docker was stopped; Ruff
and Mypy passed. After starting installed Docker, all 79 historical tests passed.
The exact YARA 4.5.8 image's upstream suite was rerun: 19/19 passed. Its failed
initial invocation used the wrong working directory; the successful run used
`/src/yara`. Logs are retained rather than treating the failed attempt as success.

The on-disk Phase 9 release audit passed all recorded checks and reports 972/974
frozen first-pass and 974/974 post-adaptation recoveries, with 22,825 and 22,889
respective exact native observations. Historical Phase 8 reports record 1,244
rule-containing files. These are independently authored *source corpora compiled
for research*, not independently acquired deployment binaries. The broad historical
native oracle was not re-executed in full during Phase 10; its evidence was preserved.

Only pre-existing Python files `src/yaradec/cli.py` (additive commands) and
`__init__.py` (version/lazy production entry point) were changed. Project metadata,
README and ignore rules were also updated for the release. Core algorithms, old CLI
subcommands, exact oracle, independent structural checker and research reports
remain intact. New functionality is in cohesive `production`, `service`, SDK and
independent scalar-checker modules.

The machine reports Apple arm64, 14 logical CPUs and 24 GiB RAM. The default two
local workers reserve up to 2 GiB plus coordination overhead, leaving substantial
memory for the host; measured typical worker RSS is much lower. Increasing workers
was measured, not assumed to scale linearly.
