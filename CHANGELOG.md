# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-19

First release. The panel has run in production since 2026-11-18 and manages all production nodes. It replaces the v1
Flask panel (retired; the importer still reads its data files). Upgrading from the v1 Flask panel: see
[docs/operations/migration.md](docs/operations/migration.md).

### Added
- **Control plane:** FastAPI + Jinja2/htmx web UI (Russian) for one administrator, SQLite (WAL) as the single source of
  truth, a worker that is the only process talking to nodes, the `mtpanel` CLI. Admin access only from an allow-listed
  address plus a password; sessions, CSRF, login limits and security headers; optional path prefix for the web UI.
- **Users, plans, billing:** expiry date (23:59 Europe/Moscow), plans with a device allowance, renewals, payment
  ledger, hard cut at expiry on every node with a node-local timer as the safety net. Connections are never limited.
- **Nodes and entry points:** telemt nodes managed through the telemt API over per-node AmneziaWG tunnels (a loopback
  node for the control host), direct and mirror entry points with their own backend, unique per host, port and TLS
  domain; ordered user links and a "not for Russia" mark. CLI: `node`, `entry`.
- **Reconciler and observation:** desired-versus-observed sync per node with guards, drift detection and backoff;
  unknown users are reported, never deleted; observe and managed modes; shadow mode for legacy nodes.
- **Statistics and alerts:** live overview, node health, traffic, devices (union of simultaneous IPs, sustained for
  10 minutes or more), per-user statistics, alert engine with acknowledge and mute.
- **Notifications:** admin Telegram bot and e-mail with fallback, notification journal with retry and cancel, editable
  Russian templates, reminder rules, announcements, dead-man ping; user messages go to every enabled channel.
- **Telegram user side and trials:** account linking by e-mail code, status and proxy addresses, links sent once in the
  welcome message; one trial flow for the bot and the website form (`mtpanel-trial` API), replacing the separate trial
  service.
- **Operations:** encrypted backups (age) with restore and a safe-mode flag, installer for the control host
  (`dedicated` and `colocated` profiles), node bootstrap and install scripts, the `mtpanel-node` helper, cutover and
  rollback scripts, importer for the v1 data, `node retire` and `node restore`.
- **Verification:** unit and integration suites (about 22,000 tests), a high-fidelity fake telemt checked against a
  real telemt build, Docker contract test for the node helper, external full-suite CI runs.

### Known limits
- SSH provisioning (M6) is a draft and is not wired into the worker; the probe (M5), hardening (M7) and the public
  self-service bot (M8-M9) are not started. Known gaps are listed in the issue tracker.

### Migrations
Database migrations 0001-0009 (`mtpanel db upgrade`).
