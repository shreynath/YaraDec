# Linux private-beta deployment profile

This profile extends the tested local Compose stack with TLS termination and removes
the API's direct published port. It defaults to loopback and is intended to sit
behind a private VPN or equivalent restricted network. The generated seven-day
self-signed certificate is only for an owned local exercise; production requires
an organization-managed certificate and private DNS.

```sh
.venv/bin/python scripts/phase11_setup_beta.py
docker compose --env-file build/phase10/deployment.env \
  -f deploy/compose/compose.yaml \
  -f deploy/private-beta/compose.override.yaml \
  up -d --build
curl --cacert build/phase11/tls.crt https://localhost:9443/health/ready
```

Do not set `YARADEC_NATIVE_VERIFICATION=runsc-attested` until a dedicated Linux
verification host passes every sandbox check and the API and worker configuration
refer to the same reviewed deployment. The standard recovery workers claim only
`verify=none` jobs. The systemd native coordinator claims only `verify=exact` jobs.

The dedicated host requires Linux 5.6+, Docker configured with a `runsc` runtime,
an image ID pinned in `YARADEC_SANDBOX_IMAGE_ID`, and access to the private database
and object endpoint. The scanner container receives none of those credentials. The
coordinator does require Docker control and is therefore high-trust infrastructure;
place it on an otherwise dedicated host and do not colocate the public API there.

Install the service account, reviewed wheel, environment file and systemd unit;
build the scanner payload from `deploy/native/Dockerfile`, record the image ID, then
run the isolation audit before enabling the pool. Never infer gVisor use from guest
output such as `dmesg`; verify the configured runtime from host-owned evidence.

Back up PostgreSQL and object storage together before migrations. Schema migration
2 adds retention metadata and is additive. Exercise restore into an isolated test
database before each beta release. Roll back API and workers together to a build
compatible with schema 2; disable exact submissions first if the verifier pool is
unhealthy. Artifact deletion is tenant scoped, refuses active jobs, removes terminal
results and records a content-free audit event.

This configuration is a deployment candidate, not private-beta readiness evidence.
It has no authorized external user or independent real-artifact cohort yet.
