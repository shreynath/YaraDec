# YaraDec 0.5.0rc1 external validation kit

Status: prepared for separately authorized distribution. This kit has not been
sent and does not authorize possession, processing, or transfer of an artifact.

## Choose one entry point

Local-only participation keeps the compiled artifact, recovered source, and
private first-attempt record in the contributor's environment. The installed
command is the supported entry point; repository scripts are not required:

```sh
python3 -m venv yaradec-env
yaradec-env/bin/python -m pip install --no-deps yaradec-0.5.0rc1-py3-none-any.whl
yaradec-env/bin/yaradec pilot doctor
yaradec-env/bin/yaradec pilot evaluate FILE --mode local \
  --provenance provenance.json --ledger first-attempts
```

The supported host is Python 3.11 or newer on macOS or Linux. Static inspection
does not execute submitted binaries. Supported classic YARA and container formats
are listed in `SUPPORTED_FORMATS.md`. YARA-X, encrypted archives, and unknown arena
layouts are not accepted. The included `production_namespaced.yarc` is benign,
project-authored Class C material for installation testing only.

Hosted participation uses the authenticated console or SDK described in `API.md`.
It is unavailable until an operator has approved the private endpoint, TLS trust,
participant identities, data policy, incident contact, sandbox host, and operational
owner. Never expose the current loopback service or reuse another tenant's token.

## Provenance and first attempt

Copy `provenance.template.json`, calculate the input SHA-256, and replace every
`REPLACE_...` value. Class A is an independently deployed or distributed artifact;
Class B is independently compiled research material; Class C is project-controlled.
Unknown provenance stays `UNKNOWN`. A different hash is not proof of independence.
Record known fixture reuse and obtain a separate overlap review before Class A/B
evidence is accepted.

The evaluator receives only the artifact and provenance record. Ground truth is
never passed to reconstruction. The command creates an exclusive reservation before
analysis and then read-only reservation, attempt, and seal records. An interrupted
or failed first attempt remains reserved. A later run requires `--post-adaptation ID`
and points back to the original seal. Local filesystem exclusivity and hashes detect
ordinary modification; they are not WORM storage. Witness or copy the seal to an
independently controlled record system when stronger immutability is required.

Exact verification can be requested with `--exact`. A normal macOS/Linux process is
reported as `ISOLATION_UNAVAILABLE`; it is never described as sandboxed. Only a
current, trusted, signed, host-bound gVisor attestation may produce `VERIFIED`.
Compilation, structural agreement, finite runtime agreement, and formal equivalence
are separate properties.

## Privacy-preserving export

No file is exported by `evaluate`. Copy `export-consent.template.json` and list only
the fields the contributor permits to leave the environment, then inspect the output:

```sh
yaradec-env/bin/yaradec pilot export first-attempts/HASH \
  --consent export-consent.json --output evidence.json
yaradec-env/bin/yaradec pilot validate evidence.json
```

Original binaries, recovered source, plaintext strings, filenames, free-form
diagnostics, and proprietary metadata are absent unless another explicit workflow
is agreed. A bundle hash detects modification; it does not prove scientific claims.
Do not share a bundle unless provenance permits result disclosure. Source-ground-
truth review is optional and remains local:

```sh
yaradec-env/bin/yaradec pilot reveal first-attempts/HASH \
  --source-bundle committed-source.json --output blinded-review.json
```

## Handling, troubleshooting, and deletion

Keep inputs and ledgers in an access-controlled directory. Stop if authorization is
ambiguous, the input hash changes, another tenant's data appears, deletion fails, or
verification is misleading. `pilot doctor` reports static readiness and the actual
native isolation level. A nonzero `pilot evaluate` exit means the request was
rejected; an analyzed unsupported artifact is instead preserved as a sealed negative.

For local deletion, securely delete the contributor-controlled input, ledger, and
export copies according to local policy; YaraDec has no hidden remote copy. For the
hosted mode, use the console delete action or `YaraDecClient.delete(artifact_id)` and
confirm later reads return 404. Backups follow the operator's disclosed retention
schedule. Report workflow feedback using `pilot-session.template.json`; omit names,
rule content, filenames, credentials, and confidential diagnostics.

