# Supported formats and verification interpretation

## Recovery backend

`classic-4.5.8/v1` targets the pinned upstream YARA 4.5.8 build at
`84b0e3cc0e42f8f8e6b84d19c97ec3ac6ff8aee8`: arena version 21, twelve sections,
64-bit little-endian record layouts. It declares its opcode set through
`yaradec versions`. The Phase 9 limitations still apply, including unsupported
noncanonical graphs and custom-alphabet base64 cases.

An arena version does not attest the compiler release. Recovery reports leave
`compiler_version` null when the input does not establish it. This is intentional.

Pinned 4.4.0 and 4.5.4 diagnostic compilers were built separately under
`scripts/phase10_compatibility.py`. One common fixture is not a compatibility
certification. The study records exact commits, source archives, binary hashes,
header hashes and observed statuses under `build/phase10/compatibility/`.
No additional complete backend is registered on that evidence alone.

Other classic versions receive unsupported-version diagnostics. YARA-X is a
separate unsupported family; no YARA-X decompilation support is claimed.

## Containers

Supported static inspection includes standalone files regardless of extension;
ZIP (including ZIP-based packages), ordinary USTAR TAR, GZIP; PE sections and
resource data entries; ELF32/ELF64 file-backed sections and load segments; and
thin 32/64-bit Mach-O file-backed sections.

ZIP64, multi-disk ZIP, encryption/passwords, RAR, 7z, XZ, BZIP2, fat Mach-O,
sparse TAR entries, links and device files are rejected or unsupported. Arbitrary
packers, encryption, process-memory objects and dynamically allocated YARA
structures are not serialized arenas and are not recovered. Mach-O segment-only
and executable overlays without explicit artifact extents are not carved.

A recognized executable with no serialized artifact is a valid negative result.
The presence of libyara, a YARA string or a magic sequence does not create source.
This product does not synthesize malware-detection rules from executable code.

## Status meanings

- `SUPPORTED_COMPILED_YARA`: declared extent passed the supported static format gates.
- `UNSUPPORTED_YARA_VERSION`: version byte observed; its unfamiliar layout was not accepted.
- `POSSIBLE_YARA_ARTIFACT`: insufficient signature/header evidence.
- `AMBIGUOUS_ARTIFACT_BOUNDARY`: a candidate has no independently established end.
- `CORRUPT_ARTIFACT`: a bounded candidate failed required invariants.
- `NO_YARA_ARTIFACT_FOUND`: no candidate was found.
- `UNSUPPORTED_CONTAINER`: container rejected or unsupported; diagnostics explain why.
- `RESOURCE_LIMIT_EXCEEDED`: a configured byte/count/time/memory budget was reached.

An analysis can find several candidates with different statuses. Discovery success
is distinct from complete source reconstruction; inspect every recovery status.
Queue `COMPLETED` means analysis finished and its report persisted, not that source
was accepted or equivalence proved.

## Verification properties

Inspection, reconstruction, compilation, structural identity, finite runtime
agreement and restricted proof are separate properties. The result lists checks
actually performed. Production performs static inspection/reconstruction. CLI
`--verify exact` explicitly reports `ISOLATION_UNAVAILABLE`, exits nonzero, and
never loads compiled input natively when an attested sandbox is absent. The API
rejects exact requests by default. A separately configured Linux gVisor pool may
admit them only after host attestation; failure never falls back to native loading
in the API or ordinary worker.

The existing trusted-fixture research commands still compile and scan under the
exact 4.5.8 image. Their evidence is separate from production analysis results.
Neither finite native observations nor the independent scalar checker establish
universal equivalence. No new proof-verified result is claimed in Phase 12. Exact
verification remains unavailable unless an accepted, current host attestation is
loaded; the controlled `runc` protocol run is compatibility evidence only.
