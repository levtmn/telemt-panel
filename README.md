# telemt-panel

A control panel for a fleet of [telemt](https://github.com/telemt/telemt) MTProto proxy nodes. One admin manages
every node and a few hundred users from a single web UI: who may connect, until when, on how many devices, through
which entry points, with statistics, alerts, notifications and billing. Payment is outside the panel (cash or bank
transfer): "billing" is an expiry date (23:59 Moscow time), reminders, plans with a device allowance and a payment
ledger.

## Features
- **Users and plans:** expiry dates, device allowance per plan, payment ledger, renewals; at expiry the user is
  disabled on every node (a node-local timer is the safety net). Connections are never limited: device overuse only
  flags the user and notifies the admin.
- **Nodes and entry points:** several telemt nodes, direct and mirror entry points (fronts forwarding with PROXY
  protocol), per-user links in a fixed order, a "not for Russia" mark.
- **Statistics:** live overview, per-node health, traffic, devices (the union of simultaneous IPs across all nodes,
  "sustained" for 10 minutes or more), alerts with acknowledge/mute.
- **Notifications:** admin Telegram bot, e-mail and an editable template set; a journal with retry/cancel; user
  messages (first connection, reminders, expiry, renewal) sent to every enabled channel.
- **User side of the bot and trials:** link the account by e-mail code, status and proxy addresses; a free trial from
  the bot or from a website form (`mtpanel-trial` API).
- **Reconciler:** the panel DB is the single source of truth; the worker compares desired and observed state per node
  and fixes the difference through the telemt API. Unknown users on a node raise an alert and are never deleted
  automatically.
- **Operations:** encrypted backups (age), restore with a safe-mode flag, shadow mode (observe a node without
  managing it), cutover and rollback scripts, node install scripts, `node retire`/`restore`.
- The UI and every user-facing message are in Russian; code, comments and docs are in English.

## Architecture
- One **control host** runs the panel and reaches every node over AmneziaWG (per-node tunnels) through the telemt
  management API; the panel never edits `[access]` tables by hand and never reloads telemt.
- Data lives in **SQLite** (WAL) with Alembic migrations; stack: Python 3.12, FastAPI, Jinja2/htmx, SQLAlchemy 2.
- systemd units: **web** (admin UI, allow-listed IP plus password), **worker** (pollers, reconciler, notifications,
  the Telegram bot; the only process that talks to nodes), **backup** (timer), **trial** (small public API).
- Nodes run telemt plus a root-owned `mtpanel-node` helper with a fixed verb set.
- Full design: [`docs/design/architecture.md`](docs/design/architecture.md).

## Requirements
- Control host: Debian 12 or Ubuntu 24.04, Python 3.12, [`uv`](https://docs.astral.sh/uv/), `age`, `zstd`, root for
  the installer; Caddy (or another reverse proxy) in front of the web unit.
- Nodes: telemt 3.5.x and an AmneziaWG tunnel to the control host.

## Install
On the control host, from an unpacked release (a checkout of this repository), as root:

```
deploy/control/install-control.sh --profile colocated     # shares the host with other services, resource caps
deploy/control/install-control.sh --profile dedicated     # a whole VM for the panel (default)
```

The installer enables the units but starts nothing; it prints the manual steps that remain (configuration, Caddy,
firewall). The colocated profile is described in [`deploy/control/colocated/README.md`](deploy/control/colocated/README.md); the
files are described in [`deploy/control/README.md`](deploy/control/README.md).

## First steps
Run `mtpanel` through the wrapper installed by the installer (`/usr/local/bin/mtpanel`; the CLI refuses to run as
root).

```
mtpanel db upgrade                                  # create / migrate the database
mtpanel admin create <username>                     # the administrator of the web UI
mtpanel node add --name <slug> --public-ipv4 <ip> --awg-ip <tunnel ip> --tls-domain <domain>
mtpanel node set-api-auth <slug>                    # store the node's API key
mtpanel node start <slug>                           # observe it (reads only)
mtpanel entry add --node <slug> --kind direct --label <label> --host <host>
```

A node starts in observe mode; `mtpanel node switch-managed` lets the panel manage it. Migrating from the old panel:
[`docs/operations/migration.md`](docs/operations/migration.md).

## CLI
`mtpanel --help` lists the groups:

| Group | What it does |
|---|---|
| `admin` | administrator accounts: create, set-password, unlock, list, logout-all |
| `backup` | encrypted backups, restore and the restore safe-mode flag |
| `cutover` | cutover night: node script, legacy export, rollback script |
| `db` | database migrations (`upgrade`, `current`, `check`) |
| `entry` | entry points: list, show, add, set, order, retire |
| `import` | import data from other systems (the v1 panel) |
| `node` | registered nodes: add, list, show, start/pause/resume, retire/restore, API key, managed/observe switch |
| `notify` | admin notifications: Telegram bot, e-mail, dead-man ping |
| `provision` | scripts that prepare and install a node |
| `shadow` | shadow mode: observe a legacy node before the cutover |
| `trial` | free trials: API and import |
| `worker` | the worker process |
| `version` | print the panel version |

## Development
```
uv sync                 # create .venv with the dev dependencies
make check              # ruff check + format check, mypy, pytest
make check-fast         # lint + mypy + tests mapped to the changed files
make test-chunks        # the whole suite in resumable chunks
.venv/bin/pytest        # tests; .venv/bin/ruff check . ; .venv/bin/ruff format . ; .venv/bin/mypy
```

The full suite is about 22,000 tests and belongs in CI. **Run the tests as a non-root user:** some of them
(file permissions, the node helper, the CLI root refusal) behave differently or fail as root. `main` is the base
branch: work on a feature branch and merge by pull request after a CI pass (see [`CONTRIBUTING.md`](CONTRIBUTING.md)). Do not run
`ruff format .` over `docs/`.

## Documentation
The map is [`docs/README.md`](docs/README.md): design, operations runbooks. New contributors start with
[`CONTRIBUTING.md`](CONTRIBUTING.md); security reports: [`SECURITY.md`](SECURITY.md).

## License
MIT, see [`LICENSE`](LICENSE).
