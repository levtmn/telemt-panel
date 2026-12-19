# deploy/control/colocated: the panel on a host it shares with other services

Profile for a control host that is **not** dedicated to the panel (decided 2026-11-14: control, Ubuntu 24.04, 1 core,
~1.9 GB RAM, behind an existing haproxy + Caddy, AWG hub, backups collected by the owner's own job). Resource caps:
`systemd/*.service.d/colocated.conf`. Install steps: `deploy/control/install-control.sh` prints them;
the cutover from the v1 panel is `docs/operations/migration.md`.

Install with `deploy/control/install-control.sh --profile colocated`. Compared with the dedicated-VM profile it:

| Dedicated VM | Colocated |
|---|---|
| users `mtpanel`, `mtpanel-ingest`, `mtpanel-upload`, `mtpanel-bot` | only `mtpanel` |
| units web, worker, ingest, backup, upload, hostconf, hubcheck, notify-failure | web, worker, backup (+timer), notify-failure |
| own Caddyfile + caddy drop-in (DNS token), nftables table, sysctl drop-in | none of them: `caddy-site.example` is handed to the Caddy owner |
| uv downloads its own CPython into `/opt/mtpanel/python` | uses the system Python 3.12 (saves disk) |
| `nftables` package installed | not installed |
| units as shipped | plus `*.service.d/colocated.conf`: memory/CPU/IO caps, `OOMScoreAdjust=500` |
| GCS upload after each backup | no upload (`OnSuccess=` cleared) |

It opens no TCP port, adds no sudoers rule, and never touches AWG, ufw, haproxy, Caddy or telemt. The test suite is never
run on the host (CI only).
