> Current offline distribution: [LOCAL_GUIDE.md](LOCAL_GUIDE.md), release 0.5.0rc2,
> tested macOS arm64/Python3.13. The previous native authority has expired; native
> jobs remain fail-closed. The historical service instructions below retain their
> original scope and are not generic Linux or hosted-deployment qualification.

# Installation and local deployment

Release candidate 0.5.0rc1 adds the Phase 14 self-service local validation workflow,
privacy-preserving evidence bundles, participant/cohort gates, and trusted host-bound
attestation verification while preserving the Phase 13 executed `runsc` evidence and
correct Linux
read permissions for the isolated scanner staging directory, while retaining the
Phase 12 attestation, retention, intake controls and local deployment behavior.
See PRIVATE_BETA_DEPLOYMENT.md and
`deploy/native/README.md` before using the TLS or native-verifier profiles.

## Five-minute static CLI start

From this repository, with Python 3.11 or newer on macOS/Linux:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/yaradec versions
.venv/bin/yaradec detect tests/fixtures/production_namespaced.yarc --json
.venv/bin/yaradec analyze tests/fixtures/production_namespaced.yarc --json -o .yaradec
```

The included compiled fixture is a nonmalicious, project-authored laboratory
example compiled by exact YARA 4.5.8. Its corresponding source is in
`tests/fixtures/exact_oracle_main.yar` and `exact_oracle_namespace.yar`.
It is not an independently acquired real-world artifact.

The analysis prints a `result_id`. Use that identifier with:

```sh
yaradec report RESULT_ID --store .yaradec
yaradec export RESULT_ID --store .yaradec --format yara -o recovered-bundle
yaradec analyze /authorized/input-directory --recursive -o .yaradec
yaradec batch /authorized/input-directory --workers 2 -o .yaradec
yaradec extract /authorized/application.zip --json -o extracted-store
```

A JSONL batch manifest contains one `{"path":"relative/or/absolute/file"}` per
line. Relative paths resolve against the manifest directory. Bad records and
failed files produce their own reports and do not terminate remaining inputs.
Results stream in completion order. Progress is observable as each line arrives.
Resume is automatic; `--no-resume` forces recomputation. Atomic result records
and process-released content locks make interrupted local workloads resumable.

Exit codes: 0 complete requested processing; 1 invalid invocation/storage/export
error; 2 negative, unsupported, incomplete or verification-unavailable analysis.
Legacy research command exit behavior is unchanged. Empty artifacts are explicitly
identified and are not counted as recovered rule files.

Profiles: interactive (60 s), standard-batch (120 s), large-artifact (180 s),
research-exhaustive (300 s). Default worker budget is 1 GiB; exhaustive is 2 GiB.
All profiles retain the core's 32 MiB arena and 100,000-instruction ceilings.
The API fixes its policy administratively and rejects client-supplied overrides.

## Owned single-machine Compose deployment

Read THREAT_MODEL.md first. This is a tested local development deployment, not
public-service approval. No paid cloud resources or image publication is required.

```sh
.venv/bin/python scripts/phase10_setup_local.py
docker compose --env-file build/phase10/deployment.env -f deploy/compose/compose.yaml up -d --build
curl http://127.0.0.1:8745/health/ready
.venv/bin/python scripts/phase10_service_smoke.py
```

Services: authenticated FastAPI, PostgreSQL, SeaweedFS S3-compatible storage,
and non-root recovery workers. Database and object data persist in named volumes.
The API binds only `127.0.0.1:8745`; storage and database have no published ports.
The storage/worker network is internal. API has a separate ingress bridge.
No production container gets the Docker socket or a user-home/repository mount.

Open http://127.0.0.1:8745/ for the researcher console. The local token is in
`build/phase10/api-token`; keep it private. Enter it in the console, choose files,
submit, refresh jobs, inspect the JSON evidence and download results. The token
is not stored by the dashboard. API docs are authenticated at `/v1/openapi.json`.

Scale recovery coordinators on the same host with `up -d --scale worker=2`.
Each coordinator starts a fresh bounded Python process for one job at a time.
Do not infer multi-host cluster capacity from a local replica test.

To stop without deleting data:

```sh
docker compose --env-file build/phase10/deployment.env -f deploy/compose/compose.yaml stop
```

`down` removes containers/network while preserving named data volumes. Do not use
`down -v` unless permanent deletion of this installation's data is intended.

## Native verification and distributed deployment blockers

The release includes a Linux-only gVisor coordinator, a narrow immutable job
protocol and a structured attestation gate. The local and private-beta profiles
leave exact verification disabled. On a dedicated Ubuntu Linux host, first run
`deploy/native/install-runsc-ubuntu.sh` without arguments as a preflight. Review
the pinned package version before invoking its explicit `--install` mode. Then run
`scripts/phase12_linux_preflight.py` and all 12 cases in
`scripts/phase12_sandbox_tests.py --runtime runsc`. Do not admit exact workers
unless the resulting attestation is accepted. A `runc` control result is never
accepted as gVisor evidence. Do not mount the Docker socket into the API or
ordinary workers, or route submissions through the historical research oracle.

No Kubernetes/Helm deployment was executed. It is deferred behind sandbox and
independent real-artifact validation, as required by milestone ordering. The
PostgreSQL/S3 worker architecture allows later replication without modifying the
core, but distributed deployment readiness is not claimed.

## Build and rollback

`requirements-production-lock.txt` pins service dependencies separately from the
unchanged historical research lock. Build with `python -m build`; package SQL and
console assets are included. Reproducible release procedures are in
RELEASE_CHECKLIST.md. An existing local source snapshot preserves pre-Phase-10 code.

Schema initialization is explicit (`python -m yaradec.service.initialize`) and
uses an advisory lock plus numbered, additive idempotent SQL migrations. Back up
PostgreSQL and objects together before upgrades and test the restore separately.
Retain the previous local image ID and database backup. Release 0.4.1 requires
schema versions 1, 2 and 3; roll back API and workers together to a build
compatible with schema 3, or restore the matching pre-migration database backup.
