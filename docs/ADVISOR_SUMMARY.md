# Advisor summary: compiler-guided YARA 4.5.8 decompilation

## Research question

Can useful YARA source be recovered from serialized YARA 4.5.8 rules while
making information loss, unsupported semantics, and validation uncertainty
explicit?

## Approach

The system safely parses version-21 arenas without loading untrusted inputs in
libyara, decodes condition and pattern virtual machines, reconstructs typed IR,
and prints canonical source. A candidate is accepted only after exact YARA
4.5.8 recompilation, normalized condition/IR/pattern checks, restricted graph
comparison where applicable, and targeted native runtime observations.

The work uses established compiler techniques—CFG recovery, symbolic
execution, typed IR, Thompson NFAs, and automata comparison—and contributes
YARA-specific format recovery, compiler-idiom reductions, XOR/base64 inversion,
explicit ambiguity evidence, layered falsification, and a reproducible exact-
version evaluation.

## Evidence

The development-exposed Phase 8 benchmark contains 1,244 rule-bearing compatible
artifacts from two pinned repositories. All were recovered, with 28,458/28,458
rule instances and 37,610/37,610 exact native observable agreements. Because
this corpus guided development, it is not presented as unbiased generalization.

Phase 9 froze that implementation and evaluated six new pinned repositories:

- 976 collected files; 974 compiled under exact YARA 4.5.8;
- frozen first pass: 972/974 complete files (99.7947%), 2,852/2,854 rule
  instances, and 22,825/22,825 exact native observations;
- post-adaptation: 974/974 complete files, 2,854/2,854 rule instances, and
  22,889/22,889 exact native observations;
- the two first-pass failures were unbounded hex-chain fragments, fixed only
  after the first-pass artifacts were cryptographically locked;
- two holdout compiled binaries duplicate development-corpus rules, so the
  cohort is not claimed to be perfectly independent.

An independent standard-library checker found two internal regex-flag
differences that the normalized primary gates intentionally omit; both arise
from exact-count canonicalization and remain recorded rather than erased.
Condition bytes matched every accepted pair. A 20-case mutation audit detected
all intended semantic corruptions, rejected three invalid candidates, and
accepted one deliberate canonical equivalent. Ten malformed arenas were
rejected without crash or timeout. Four bounded stress artifacts—up to 1,000
rules, 500 strings, and 1,000 condition terms—were recovered after fixing a
recursion defect exposed by the audit.

## Formal and empirical guarantees

The system proves byte-language equivalence only for a restricted assertion-
free pattern model. Exact recompilation and selected independent structure
checks provide stronger evidence about the compiler representation. Native
runtime comparisons cover rule decisions and string identifiers, counts,
offsets, lengths, and bytes on finite generated samples. None of these is a
formal proof of complete YARA scanner equivalence or recovery of original
source text.

## Information loss

Compiled rules omit comments, formatting, many author spelling choices, and
some transformation provenance. Controlled base64 experiments demonstrate
distinct source expressions with identical relevant compiled structures and
matching behavior. The correct claim is canonical equivalent recovery within a
defined model, not unique inversion.

## Novelty assessment

The strongest publication framing is: **a practical compiler-guided YARA
decompiler with independently checked recovery**. The main research value is
the combination of YARA-specific reverse engineering, fail-closed
reconstruction, exact-version recompilation, restricted proofs, native
occurrence oracles, mutation testing, information-loss witnesses, and a frozen
external holdout protocol. General compiler and automata algorithms should be
cited as established methods rather than claimed as novel.

The archived 2019 YaraDec accepts only older serialized formats 11/12, does not
recover conditions, and rejected the version-21 Phase 9 artifact in an actual
run. The Reversing 2020 `yara-rules-re` tools inspect/disassemble bytecode but
are not a directly comparable full-source decompiler.

## Current limitations

The implementation is pinned to YARA 4.5.8. Seven interpreter opcodes with no
pinned compiler emitter remain decoded-only. The independent checker is
structural, not a second semantic implementation. Runtime evidence is finite;
repository files are correlated; namespace assignment and erased source choices
cannot always be reprinted; and arbitrary irreducible pattern graphs remain
fail-closed.

No model inference or training was performed. The only unseen failures had a
deterministic source-verified solution, so fine-tuning is not justified for the
current semantic-decompilation objective.

## Demonstration and presentation

`scripts/demo_phase9.sh` compiles a nonmalicious fixture, inspects arena
sections, decodes conditions and patterns, emits source, recompiles it, and
runs the pinned native occurrence comparison. It produces a self-contained
verification report under `build/phase9/demo/`.

Suitable presentation formats are a compiler/reverse-engineering systems paper,
an artifact-evaluation package, or a security tooling demonstration. Venue
selection should be checked against current calls and scope before submission.

## Next three priorities

1. Implement a second, independently authored semantic checker for a small
   condition subset and compare it against both compiled pairs and mutations.
2. Expand property-based occurrence tests with automatic counterexample
   minimization, especially empty matches, same-offset alternatives, and long
   fragment chains.
3. Create a versioned Git repository and artifact manifest after review,
   preserving the Phase 8 archive and immutable Phase 9 first-pass lock.
