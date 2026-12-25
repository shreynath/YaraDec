# Phase 13 external artifact contributor package

Status: ready for separately authorized distribution; not yet sent. This package
does not authorize collection or transfer by itself.

## Choose a processing path

Use **local-only** when raw compiled rules or recovered output may not leave the
contributor's environment. Use **private-service** only after the project operator
provides an individual private endpoint and tenant credential. Never send an
artifact to a public upload service, email attachment, issue tracker or chat.

Eligible evidence must be Class A (authorized production/distributed compiled
rules) or Class B (compiled independently by the contributor without YaraDec's
fixture generator). Class C project fixtures are controls and do not qualify.
The contributor must be able to state the producer, authorization basis, permitted
retention and redistribution scope. Source is optional.

## Local-only first attempt

1. Verify the supplied wheel against `SHA256SUMS` and create an isolated Python
   environment with Python 3.11 or newer.
2. Install without dependency resolution:

   ```sh
   python3 -m venv yaradec-env
   yaradec-env/bin/python -m pip install --no-deps yaradec-0.4.1-py3-none-any.whl
   ```

3. Copy `contributor-manifest.template.json` outside the package and replace every
   `REPLACE_...` value. Compute the artifact hash locally with `sha256sum` or
   `shasum -a 256`. Select `local-only`; choose `aggregate-only` if recovered
   source must not be retained.
4. Run Stage A exactly once and preserve the output directory unchanged:

   ```sh
   yaradec-env/bin/python phase12_intake.py evaluate contributor-manifest.json \
     --output first-attempt
   ```

5. Return only the files permitted by the manifest. If raw transfer is prohibited,
   retain `first-attempt/private-results/` locally and return the content-free
   evaluation JSON or agreed aggregate fields.

If source is available, commit to the evaluator bundle before Stage A by recording
its SHA-256 in `ground_truth_commitment`. A separately designated evaluator may
run Stage B only after the immutable first attempt has been sealed:

```sh
yaradec-env/bin/python phase12_intake.py reveal first-attempt/evaluation.json \
  evaluator-reveal.json --output reveal
```

Compilation, structural comparison and finite runtime agreement must be reported
as separate properties. None alone establishes semantic equivalence.

## Private-service path

The operator supplies a private URL, certificate trust instructions and a unique
tenant token through an agreed private channel. Use the console or SDK to upload,
inspect, export and delete. Confirm deletion by receiving 404 for the artifact and
job identifiers. Do not reuse another participant's token or result link.

## Stop and report

Stop before transfer if authorization is ambiguous, the hash changes, the file
contains unrelated sensitive material, or the selected retention terms cannot be
honored. During processing, stop for cross-tenant visibility, unexpected network
transfer, incorrect deletion, a misleading verified status or credential exposure.
Use the agreed incident channel; do not include rule content or credentials in the
report.

Contributors receive identification, recovery status and timing, reconstructed
output where permitted, explicit unsupported features, verification evidence and
deletion confirmation. The project does not publish or redistribute any artifact,
source or recovered rule without separate written permission.
