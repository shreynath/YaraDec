# Private artifact retention and deletion policy

The default tenant retention period is 30 days from upload. Schema migration 3
backfills and requires an explicit `retention_until` value. Ordinary workers run a
bounded retention sweep at least once per minute while healthy; active queued or
running jobs are fenced from deletion. Expired inactive artifacts, terminal result
records and unreferenced tenant objects are deleted together, quota usage is reduced,
and a content-free `retention_deleted` audit event remains.

Participants may delete sooner through the authenticated artifact DELETE endpoint.
Cross-tenant identifiers return 404. Raw nonretention research intake uses a private
temporary directory and does not copy the artifact into the retained evaluation
store. Recovered blinded results are retained only when the manifest selects
`private-evaluation`; otherwise the report is aggregate-only.

Database and object backups are one operational unit. A deletion removes live data,
not bytes already present in a prior protected backup. Pilot disclosures must state
the backup schedule, access restriction and expiry before participation. Restores
must reapply retention before serving traffic. Backup operators must not inspect or
export artifact content except for an authorized incident. Logs, metrics, traces and
pilot worksheets contain only bounded identifiers/statuses, never rule contents.

Orphan objects from a crash between object persistence and metadata commit are not
yet automatically collected. They remain a known limitation requiring a reviewed
tenant-safe garbage collector before broader operation.
