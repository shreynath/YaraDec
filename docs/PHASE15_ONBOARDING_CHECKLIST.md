# Contributor onboarding checklist

This is the single supported local-only onboarding path. It uses only commands included
in the approved package. The hosted path is unavailable unless the operator separately
supplies an approved private URL, CA certificate, unique tenant credential, data policy,
and incident contact.

## Receive and verify

- [ ] Receive `yaradec-0.5.0rc1-research-collaboration.zip`, its sidecar Phase 15
      package manifest, and the outer ZIP SHA-256 through the approved channel. Do not
      use an unreviewed public mirror.
- [ ] Compare the outer ZIP hash to `collaboration-package-manifest.json`.
- [ ] Extract the outer ZIP into a new access-controlled directory and verify its
      members using `sha256sum -c SHA256SUMS` on Linux or
      `shasum -a 256 -c SHA256SUMS` on macOS.
- [ ] Extract `yaradec-0.5.0rc1-contributor-kit.zip` into a separate subdirectory and
      verify its own `SHA256SUMS` before using the wheel or templates.
- [ ] Confirm Python 3.11 or newer with `python3 --version`. Supported hosts are macOS
      and Linux; native sandbox verification additionally requires the separately
      approved Linux gVisor configuration.

## Install and diagnose

```sh
python3 -m venv yaradec-env
yaradec-env/bin/python -m pip install --no-deps yaradec-0.5.0rc1-py3-none-any.whl
yaradec-env/bin/yaradec --version
yaradec-env/bin/yaradec pilot doctor
```

- [ ] Confirm the version is `0.5.0rc1` and `static_ready` is true.
- [ ] Treat `ISOLATION_UNAVAILABLE` as the expected lower verification level unless
      this exact host has its own accepted attestation. Never reuse another host's claim.
- [ ] Optionally run the included `production_namespaced.yarc` control first. It is
      benign Class C installation material and cannot count as external evidence.

## Prepare authorized material

- [ ] Confirm you are authorized to possess and analyze the compiled artifact.
- [ ] Choose Class A only for an independently deployed or distributed artifact. Choose
      Class B only for material independently compiled using your own YARA workflow.
- [ ] Keep project fixtures and internal test material Class C; keep uncertain origin
      `UNKNOWN`. A novel SHA-256 does not establish independence.
- [ ] Copy `provenance.template.json`; record the artifact SHA-256, pseudonymous producer
      and participant IDs, date, compiler environment if known, authorization reference,
      retention/disclosure/redistribution permissions, source availability,
      confidentiality, fixture reuse, and overlap-review status.
- [ ] If source ground truth will be evaluated, create its commitment before recovery.
      Do not place source or expected answers in the recovery directory.

## Execute and inspect

```sh
yaradec-env/bin/yaradec pilot evaluate AUTHORIZED_FILE --mode local \
  --provenance provenance.json --ledger first-attempts
```

- [ ] Preserve the first-attempt directory and seal. A failure or interruption remains a
      scientific result; do not delete it and rerun under the same identity.
- [ ] Inspect `attempt.json` and, when retention was authorized, the private recovery.
- [ ] Check format/recovery status, rule counts, independent structure, compilation,
      runtime status, sample count, resource measurements, limitations, and errors.
- [ ] Do not interpret compilation or finite runtime agreement as formal equivalence.
- [ ] Record later fixes only with `--post-adaptation ID`.

## Consent, export, and review

```sh
yaradec-env/bin/yaradec pilot export first-attempts/INPUT_SHA256 \
  --consent export-consent.json --output evidence.json
yaradec-env/bin/yaradec pilot validate evidence.json
```

- [ ] Start from `export-consent.template.json` and remove every field you do not permit
      to leave the environment.
- [ ] Open `evidence.json` before sharing it. Confirm it contains no artifact bytes,
      recovered source, plaintext strings, filenames, credentials, or sensitive notes.
- [ ] Share only through the approved channel. A valid hash establishes integrity under
      the stated trust assumptions; it does not prove the recovery claim.
- [ ] If source is unavailable, leave that fact unchanged. Source is optional.

## Batch, feedback, and deletion

- [ ] For a small authorized batch, repeat `pilot evaluate` for each artifact so each
      receives its own immutable first-attempt record; do not merge denominators.
- [ ] Complete `pilot-session.template.json` without names, employer, rule content,
      filenames, credentials, or confidential diagnostics.
- [ ] Delete contributor-controlled inputs, ledgers, exports, environments, and temporary
      files according to the declared local policy after the retention period. YaraDec
      has no remote copy in local-only mode.
- [ ] In an approved hosted session, use console deletion or
      `YaraDecClient.delete(artifact_id)` and confirm subsequent reads return 404.
- [ ] Stop and use the approved incident contact for cross-tenant visibility, credential
      exposure, unexpected transfer, failed deletion, corrupted output, or misleading
      verification status.

