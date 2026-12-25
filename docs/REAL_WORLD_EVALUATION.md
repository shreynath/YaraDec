# Independent compiled-artifact acquisition

No independently acquired compiled artifact has been admitted to the Phase 10
cohort. All measured recovery inputs so far are existing laboratory compilations
or the project's controlled fixtures. Do not present the 974-file holdout as a
source-unavailable deployment cohort.

Public-source acquisition investigation on 2026-11-21:

- `VirusTotal/yara-python` tree at
  `dd347a9c54cd086e3a4d93a5379a2bdb53ef32f6`: no `.yarc`/`.yarac` artifacts found.
- `ThanhTuanjk/automated-malware-analyzer` at
  `0a649e4409e6c9de640d6b1363b6e978f32aec2b`: README mentions a compiled cache,
  but the inspected tree did not contain one. README text was not counted as a file.
- `SCChien/yara-malware-detector` at
  `c96632766aa9dfcccadfd3f6f64327b334a4d1d6` lists a 50,746,046-byte
  `src/rules/.compiled_rules.yarc`. Repository metadata supplied no license, and
  `/LICENSE` returned 404. It was not downloaded or admitted. It also exceeds
  the current core arena ceiling. Obtain permission and establish provenance
  before evaluating it; public visibility alone was not treated as authorization.

No restricted intelligence service, partner system or proprietary rule collection
was accessed. No external organization was contacted. Collaborator artifacts and
permission records remain an acquisition blocker.

## Collaborator manifest

Provide JSONL records with all these fields:

```json
{"path":"authorized-export.bin","sha256":"ACTUAL_64_HEX_DIGEST","source":"application/version or authorized provider","collected_at":"2026-11-22","authorization":"owner permission or applicable license reference","redistribution":"prohibited or stated license","source_ground_truth":false,"independently_compiled":true}
```

The sample above is a format example, not an acquired artifact. Relative paths
resolve against the manifest. Then run:

```sh
python scripts/phase10_evaluate_inputs.py intake.jsonl --output build/private-intake
```

The evaluator records discovery, boundaries, extraction lineage, recovery status,
verification evidence and manual-review requirement; it rejects mismatched hashes
or missing provenance. Source-known and source-unavailable records remain distinct.
Only the local private store contains recovered content. Do not redistribute it
without its owner's permission.

## Negative and container evaluations

`phase10_negative_evaluation.py` evaluated 1,740 inputs: 1,000 seeded random files;
100 each of controlled PE, ELF, thin Mach-O, ZIP and incidental-signature text;
200 installed OS files, 20 installed PNGs and 20 installed PDFs. No supported
compiled artifact was falsely accepted. Unsupported containers and ambiguous magic
were reported explicitly. This sample does not establish population-wide precision.

Four controlled PE/ELF/Mach-O/ZIP positives had exact boundaries and successful
identification. They share test authorship with the extraction implementation;
an independently prepared, blinded positive-container cohort remains unfulfilled.
