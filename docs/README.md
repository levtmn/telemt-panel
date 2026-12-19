# Documentation map

The project overview and the quick start are in the [root README](../README.md); the contribution process is in
[`CONTRIBUTING.md`](../CONTRIBUTING.md) and the security policy in [`SECURITY.md`](../SECURITY.md).

## Design
- [`design/architecture.md`](design/architecture.md): the full reviewed design in English: schema, algorithms, node
  layout, provisioning, security, migration/cutover, tests. **Source of truth for implementation details.**
- [`design/architecture.ru.md`](design/architecture.ru.md): the Russian original of the same design. Keep both in sync.
- [`design/research/telemt-api.md`](design/research/telemt-api.md): source-level research of the telemt v3.5.11
  management API (endpoints, IP tracking, persistence, hot reload, metrics).
- [`design/trial-api.md`](design/trial-api.md): the trial API contract (`POST /api/trial/request|verify`) for a
  website form.

## Operations
- [`operations/migration.md`](operations/migration.md): upgrading from the v1 Flask panel; importer and cutover.
- [`operations/cutover-host-changes.md`](operations/cutover-host-changes.md): every host-level change of the cutover
  and rollback scripts, in one place.
- [`operations/node-bootstrap.md`](operations/node-bootstrap.md): installing a node (`mtpanel-node` helper, telemt,
  AWG).
- [`operations/node-helper.md`](operations/node-helper.md): the `mtpanel-node` verb reference and threat model.
- [`operations/operations-shadow.md`](operations/operations-shadow.md): shadow-mode runbook (observe nodes without
  managing them).
- Control host installation: [`deploy/control/README.md`](../deploy/control/README.md) and the colocated profile
  [`deploy/control/colocated/README.md`](../deploy/control/colocated/README.md).
- Development VM scripts: [`deploy/dev/`](../deploy/dev).
