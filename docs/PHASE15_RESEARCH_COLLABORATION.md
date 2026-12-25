# YaraDec independent research collaboration

## One-page summary

YaraDec is a deterministic static-analysis system for reconstructing source-equivalent
YARA rules from supported classic compiled artifacts. Its primary backend targets the
upstream YARA 4.5.8 serialized arena at commit
`84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`: file version 21, twelve sections,
64-bit little-endian layouts. It can also locate bounded candidates in supported ZIP,
TAR, GZIP, PE, ELF, and thin Mach-O containers. It does not claim support for every
YARA release, YARA-X, encrypted archives, arbitrary packers, memory-only structures,
or every compiled pattern graph.

The research problem is that compilation discards comments, formatting, source aliases,
some original spellings, and other information. YaraDec therefore reconstructs a
verified semantic equivalent when the retained evidence permits one; it does not claim
to recover the author's verbatim source. Unsupported or ambiguous cases fail closed.
No model inference or training is part of parsing, recovery, or verification.

The architecture is: bounded static container inspection → strict arena validation →
deterministic disassembly and typed intermediate representation → namespace-aware
source rendering → independent structural checks → optional exact YARA 4.5.8
compilation and finite runtime comparison. Native loading of an untrusted compiled rule
is permitted only on a matching Linux gVisor host with a trusted, signed, current,
host-bound attestation. Ordinary local analysis remains static and reports native
verification as unavailable.

Existing evidence includes a frozen independently authored public corpus, exact compiler
and native-runtime checks, independent structural and mutation checks, controlled
performance measurements, tenant-aware API tests, retention/deletion tests, deployed
fault recovery, and twelve real gVisor probes. Phase 14 produced a reproducible
`0.5.0rc1` release, but actual adoption evidence remains zero Class A artifacts, zero
Class B artifacts, zero independent producers, and zero external participants. Those
internal and historical categories are reported separately and do not establish
universal correctness, production capacity, formal equivalence, or security certification.

The preferred collaboration request is: **Would you be willing to independently
evaluate YaraDec against one or more nonconfidential compiled YARA artifacts that you
are authorized to analyze?** The default local-only path keeps the artifact, recovered
source, and private first-attempt record inside the contributor's environment. A
contributor chooses which metadata may be exported. Original source is optional; when
available for a ground-truth track, it is committed before recovery and revealed only
to an authorized evaluator after the first attempt is sealed.

Contributors need Python 3.11 or newer on macOS or Linux, the approved wheel and its
hash, and an authorized compiled artifact. They run `yaradec pilot doctor`, prepare a
provenance record, execute `yaradec pilot evaluate`, inspect the private result, and use
an explicit consent file with `yaradec pilot export`. No artifact bytes, recovered
source, plaintext strings, filenames, or proprietary metadata are exported by default.
A hosted option requires separate operator approval for identities, private TLS/PKI,
network boundaries, data policy, incident response, tenant credentials, and the actual
sandbox host; no public service is available.

Each participant confirms authorization, provenance Class A or B, retention and
disclosure permissions, confidentiality restrictions, and known fixture reuse. The
project retains rejected, unsupported, duplicate, partial, and inconclusive submissions
in the relevant denominators. Contributors receive recovery status, supported source
where permitted, structural/compilation/runtime evidence actually performed, explicit
limitations, an integrity-checked evidence bundle, and deletion guidance.

Publication or attribution is never implied by participation. Artifact ownership does
not transfer. Source, binaries, recovered rules, participant identity, and organization
identity are not published or redistributed without separate written permission.
Aggregate results will distinguish Class A, Class B, internal Class C controls, frozen
holdouts, post-adaptation runs, user-pilot evidence, and hosted deployment evidence.
Attribution form, review rights, embargo needs, and withdrawal limits must be agreed
before accepting a contribution.

## Package map

- `ONBOARDING.md`: participant checklist and five-minute local flow.
- `COHORT_PROTOCOL.md`: fixed blinded evaluation and denominator rules.
- `RECRUITMENT_DRAFTS.md`: five ready-to-review communications; none are sent.
- `yaradec-0.5.0rc1-contributor-kit.zip`: local analysis package.
- `yaradec-0.5.0rc1-pilot-kit.zip`: session and feedback package.
- `yaradec-0.5.0rc1-operator-approval-kit.zip`: hosted-pilot approval materials.

