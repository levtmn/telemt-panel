# deploy/control: control VM deployment files (M1)

Everything needed to put the panel on a fresh Debian 12 control VM. Design references are
`docs/design/architecture.ru.md` sections 1.2 (processes, hardening, directories), 11.1 (network)
and 13 (operations). `tests/unit/test_deploy_control.py` checks all of it statically and, for the
scripts, functionally with fake `gcloud`, `curl`, `awg`, `systemctl` and friends.

| File | Installed as | Notes |
|---|---|---|
| `install-control.sh` | run once, as root | idempotent first-time installer; enables the units, starts nothing |
| `systemd/*.service`, `systemd/*.timer` | `/etc/systemd/system/` | web, worker, ingest, backup, upload, hostconf, hubcheck, notify-failure@ |
| `systemd/caddy.service.d/mtpanel.conf` | `/etc/systemd/system/caddy.service.d/` | DNS token comes from `/etc/caddy/caddy.env` |
| `sysusers.d/mtpanel.conf` | `/etc/sysusers.d/` | `mtpanel`, `mtpanel-ingest`, `mtpanel-upload`, `mtpanel-bot` (`caddy` comes from its package) |
| `tmpfiles.d/mtpanel.conf` | `/etc/tmpfiles.d/` | the directory table of design 1.2, plus the few directories it implies |
| `sysctl.d/90-mtpanel.conf` | `/etc/sysctl.d/` | forwarding off |
| `mtpanel` | `/usr/local/bin/mtpanel` | runs the CLI as the `mtpanel` user through `systemd-run` |
| `Caddyfile`, `nftables.conf`, `mtpanel.toml.example` | rendered by hand | templates: `render.sh TEMPLATE KEY=VALUE...` fills and validates the placeholders |
| `caddy.env.example`, `failure-notify.env.example` | `/etc/caddy/caddy.env`, `/etc/mtpanel/failure-notify.env` | mode 0600, root; the values are placeholders |
| `upload.sh`, `hostconf.sh`, `hubcheck.sh`, `notify-failure.sh`, `notify-if-failed.sh` | run from the release by the units | `lib.sh` holds the shared helpers of the first three |

`upgrade.sh` and `set-egress` belong to milestone M7 and are not here.

Contracts other components rely on:

- `/run/mtpanel-hubcheck/result.json`: booleans only (`awg_query_ok`, `awg_allowed_ips_ok`,
  `ipv4_forwarding_off`, `ipv6_forwarding_off`, `ok`).
- `/var/lib/mtpanel-upload/last.json`: `ok`, `finished_at`, `uploaded`, `skipped`, `failed`,
  `error`, `last_upload_at`, `last_object`.
- Backups land in `/var/lib/mtpanel/backups/` as `*.age` files (design 13.1: `TIMESTAMP-KIND.tar.zst.age`;
  hostconf writes `TIMESTAMP-hostconf.tar.zst.age`). They are written under a temporary name that
  does NOT end in `.age` and renamed when complete: the uploader picks up every `*.age` it sees and
  never re-uploads (the bucket role cannot overwrite). The files must be mode 0640 (the directory
  is setgid `mtpanel-upload`): a file created by `mkstemp` is 0600 and the uploader could not read
  it. Names may use only letters, digits, dot, dash and underscore; others are skipped.
- Nobody rotates the `*-hostconf.tar.zst.age` files locally (they are small); the uploader and
  hostconf never delete anything.

Where this deployment differs from the design text, and why (each is covered by a test):

- **Failure alerts for restarting units.** `OnFailure=` fires only when a unit reaches the `failed`
  state, and `Restart=always` with `StartLimitIntervalSec=0` (design 1.2) never does, so a crash
  loop or a watchdog kill of the worker would stay silent. web, worker and ingest therefore also
  have `ExecStopPost=-+.../notify-if-failed.sh %n`, which starts the same notifier instance when a
  run ends in anything but a clean stop. The notifier keeps a start limit (one start per instance
  per 10 minutes), so a crash loop produces one message per unit per window.
- **DNS from the panel users.** On GCE the metadata address is also the VM's resolver. The output
  chain accepts port 53 to it before the design's metadata drop, otherwise the panel and Caddy
  could not resolve any name. The token endpoint (HTTP, port 80) stays blocked for them.
- **Master key.** Besides `LoadCredential=` for web and worker only, every other unit hides
  `/etc/mtpanel/master.key` with `InaccessiblePaths=`, so a root-run unit (hostconf tars
  `/etc/mtpanel`) cannot read it either.
