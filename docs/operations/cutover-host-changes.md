# Cutover: every host-level change, in one place (for `network-agent` to approve once)

This lists everything the generated `cutover-node.sh` and its `rollback-node.sh` change on ONE node, in the
order they do it. It is derived from `src/mtpanel/cutover/templates/*.tmpl` and `script.py`, not from memory.
The scripts print the same list for the host they run on: **`sudo bash cutover-node.sh --check`** (and
`rollback-node.sh --check`) print every step as `APPLY` or `SKIP` with the live state of the host (which users
exist, which units are active or enabled, which files would be replaced, which unit files of telemt stay) and
change nothing. A real run prints the same plan before it starts. The step ids (`C01`...`C22`, `R01`...`R08`)
are the ones in the tables below; a test keeps this file and the scripts in step.

Scope: node-a, node-b, node-c (belong to `network-agent`) and control. One telemt restart per node. Listeners,
ports, domains, secrets and `mask_*` / `tls_*` / `disable_colors` do not change, so every user link stays the same.

## What the design needs, and what it does not

For the panel to manage a node through the telemt API ("managed mode") the node needs: the split config with the
API writable (`C09`, `C11`-`C14`, `C17`, `C18`, `C20`), the user `telemt` that owns the access file (`C03`), and the
legacy writers off (`C01`, `C02`). Everything else is optional:

| Part | Steps | Needed for API-only managed mode? | Flag to skip it |
|---|---|---|---|
| SSH provisioning of milestone M6 (**frozen**): user `mtpanel`, sudoers, forced-command key, `/etc/mtpanel-node` | C04, C06, C07, C10 | **No.** Only the frozen M6 uses them. The user can log in by key but only runs the forced command. | `--no-ssh-provisioning` |
| Node helper `/usr/local/sbin/mtpanel-node` | C05 | Only as the forced command (M6) and as `ExecStart` of the expiry safety net. Not installed when both are skipped. | skip both flags above/below |
| Node-local expiry safety net (design 7.4): `mtpanel-expire.service/.timer` | C15, C16 (enable), C19 | No: the panel disables expired users through the API. It is the safety net for a panel outage, so we recommend keeping it. | `--no-expire-timer` |
| `systemd-timesyncd` and journald limits (host-wide) | C21, C22 | No. Restarts `systemd-journald` on a shared host. | `--no-system-tuning` |
| API `listen` rebound to `0.0.0.0:<port>` | C11, C18 | **No, and it is OFF by default** (owner decision 2026-11-18): the node's API keeps its current `listen` (the tunnel address, or `127.0.0.1` on the control host's own node) and the whitelist gets the panel's address added. Rebinding is only for a node whose API is not reachable from the panel today. | `--rebind-api-listen` turns it ON (the old behaviour) |
| Legacy writer timers disabled, not only stopped | C01 | Required so that `telemt-access-sync.timer` cannot come back after a reboot and overwrite the panel's users. | `--disable-unit UNIT` (repeatable) |

All flags are given to `mtpanel cutover script` when the script is generated (they are baked into it; the
generator prints a `warning:` for each skipped group). **The defaults are unchanged**: without a flag the script does
everything in the tables below, except that nothing is disabled unless `--disable-unit` is given. The API `listen`
address is **kept** by default (the whitelist gets the panel's address); `--rebind-api-listen` rebinds it to `0.0.0.0`.

Suggested for node-c and node-b (the owners decide):

```
mtpanel cutover script node-c --telemt-toml telemt-node-c.toml --api-auth-file node-c.auth \
  --telemt-bin /usr/local/bin/telemt \
  --disable-unit telemt-access-sync.timer --stop-unit telemt-access-sync.service \
  --no-ssh-provisioning --no-system-tuning --out cutover-node-c.sh
```

With these flags the host changes are C01, C03, C05 (helper, for the timer), C08, C09, C11-C20 and nothing else.
No `--ssh-public-key-file` is needed with `--no-ssh-provisioning`.

## Preconditions that stop the script before anything changes (exit 2 or 3)

Read-only, in this order: root; commands present; `/etc/telemt.toml` is a regular file whose sha256 is the file the panel
imported (3); `<config>.legacy` absent or identical; the telemt binary exists and is executable; the unit exists
(`systemctl cat`); **the effective `ExecStart` of the unit is exactly `<binary> <config>`** (2). The new drop-in keeps
only those two words, so an `ExecStart` with another argument, another binary, a `-`/`@`/`+` prefix or another config path
is refused rather than silently rewritten. Without any readable `ExecStart` it only warns.

**Nothing else on the host may still name the old config path** (checked by `--check` and by a real run, exit 2, nothing
changed). `C20` moves `/etc/telemt.toml` to `/etc/telemt.toml.legacy`, so the script reads `systemctl cat` of the telemt
unit and refuses when any `ExecStart*`/`ExecStop*`/`ExecReload*` line of a drop-in other than `95-mtpanel-cutover.conf`
has a word equal to `/etc/telemt.toml` (also as `--opt=/etc/telemt.toml`), or when a `.path` unit in `/etc/systemd/system`,
`/run/systemd/system`, `/usr/lib/systemd/system` or `/lib/systemd/system` has `PathModified=` or `PathChanged=` on that
path. It prints the drop-in or unit name and the line. The fix: prefix the command with `-`
(`ExecStartPost=-/bin/chown ...`, a failing command is then ignored) or remove the line, then `systemctl daemon-reload`;
for a `.path` unit `systemctl disable --now NAME` (and remove it). control had `chown-config.conf`
(`ExecStartPost=/bin/chown ... /etc/telemt.toml`) and `telemt-toml-chown.path` (`PathModified=/etc/telemt.toml`).

## The cutover script, in order

"Rollback on failure" means what the script's own failure handling does when a step fails before the legacy config
has been moved (`C20`); see the section after the table.

| Id | Step | What exactly (owner:group mode) | Optional? | Rollback on failure |
|---|---|---|---|---|
| C01 | Disable and stop legacy units | `systemctl disable --now UNIT` for each `--disable-unit` that is *enabled* (a disabled one is only stopped if active). Done before C02. Example: `telemt-access-sync.timer`. | Only if a unit is named | enabled again, then started if it was active |
| C02 | Stop legacy units | `systemctl stop UNIT` for each `--stop-unit` that is *active* (the old panel, notifier timers, `telemt-access-sync.service`). They stay stopped on success. | Only if a unit is named | started again (`--start-unit` list; default: reversed) |
| C03 | User `telemt` | `useradd --system --user-group --home-dir /var/lib/telemt --no-create-home --shell /usr/sbin/nologin telemt`, only if missing | needed | kept |
| C04 | User `mtpanel` | `useradd --system --user-group --home-dir /home/mtpanel --no-create-home --shell /bin/sh mtpanel` if missing; always `usermod -p '*' mtpanel` (no password, but not locked, so sshd accepts its key) | `--no-ssh-provisioning` | kept |
| C05 | Node helper | `/usr/local/sbin/mtpanel-node` root:root 0755 (replaces an existing file) | skipped when both `--no-ssh-provisioning` and `--no-expire-timer` | kept |
| C06 | sudoers | `/etc/sudoers.d/mtpanel` root:root 0440, checked with `visudo -cf` before it is moved into place: `Defaults!/usr/local/sbin/mtpanel-node env_keep += "SSH_ORIGINAL_COMMAND"` and `mtpanel ALL=(root) NOPASSWD: /usr/local/sbin/mtpanel-node --ssh` | `--no-ssh-provisioning` | kept |
| C07 | Forced-command key | `<home of mtpanel>/.ssh/authorized_keys` root:root 0644 (`.ssh` 0755, home 0755 root:root if it has to be created): one line `restrict,from="<panel tunnel address>",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" ssh-ed25519 ...`. **Overwrites** the file if it exists. No other user's `authorized_keys` is touched. | `--no-ssh-provisioning` | kept |
| C08 | Check | `runuser -u telemt -- test -x <binary>`: the binary must be runnable by `telemt` (read-only) | needed | n/a |
| C09 | Directories | `/etc/telemt` root:telemt 0750, `/etc/telemt/access` telemt:telemt 0700, `/var/lib/telemt` telemt:telemt 0700 (created if missing; an existing one gets this mode and owner) | needed | newly created ones removed if empty |
| C10 | `/etc/mtpanel-node` | root:root 0700, stays empty (the M6 firewall file would go there) | `--no-ssh-provisioning` | removed if it was created and is empty |
| C11 | New root config | `/etc/telemt/telemt.toml` root:telemt 0640. Content: the legacy file with the eight `[access.*]` tables cut out, `include = "access/access.toml"` as the first line (or right after the file's plain top-level keys, see "The shape of the new root file" below), and **only these keys of `[server.api]`** set (the table is created if absent): `enabled = true`, `listen`, `whitelist = [<panel tunnel address>/32, "127.0.0.1/32"]` (plus `<listen address>/32` when the kept `listen` is a specific non-loopback address, because the health check runs from the node; with `listen = "127.0.0.1:<port>"`, the loopback node, `listen` stays `127.0.0.1` and the whitelist is the panel's address, `127.0.0.1` for a colocated panel, plus `127.0.0.1/32`), `auth_header` (the key from `--api-auth-file`; unchanged lines stay as they are), `read_only = false`. `listen` stays as it is (a missing or unusable `listen` stops the generator and names `--rebind-api-listen`); it becomes `0.0.0.0:<api port>` only with `--rebind-api-listen`. Every other byte of the legacy file (comments, order, `mask`, `mask_host`, `mask_port`, `tls_domain`, `tls_domains`, `disable_colors`, listeners, inline tables) is unchanged. | `listen` rebound only via `--rebind-api-listen` | file removed (or the previous copy restored) |
| C12 | Access file | `/etc/telemt/access/access.toml` telemt:telemt 0600: the eight access tables of the legacy file (empty ones declared). Written by the telemt API from now on | needed | removed / restored |
| C13 | Lock file | `/etc/telemt/telemt.toml.lock` telemt:telemt 0600 (created empty if missing, content kept otherwise) | needed | removed if created |
| C14 | Drop-in | `/etc/systemd/system/telemt.service.d/95-mtpanel-cutover.conf` root:root 0644: `User=telemt`, `Group=telemt`, `WorkingDirectory=/var/lib/telemt`, `ExecStart=` (reset) then `ExecStart=<binary> /etc/telemt/telemt.toml`, `Environment=RUST_LOG=info,telemt::links=off`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `ReadWritePaths=/etc/telemt/access /etc/telemt/telemt.toml.lock /var/lib/telemt [--read-write-path ...]`. The unit file and **every other drop-in of the unit** (for example `LogFilterPatterns=`, `MemoryHigh=`/`MemoryMax=`) are left byte for byte; an existing drop-in directory is not chmod-ed. This is the only change to the unit; it changes the user, the working directory and the config path of telemt. | needed | removed |
| C15 | Expiry units | `/etc/systemd/system/mtpanel-expire.service` and `.timer` root:root 0644 (design 7.4; the service runs `mtpanel-node expire-sweep` as `telemt` every minute) | `--no-expire-timer` | removed / restored |
| C16 | Reload | `systemctl daemon-reload`; `systemctl enable mtpanel-expire.timer` (the enable only with the timer) | reload needed | `disable`, reload again |
| C17 | Restart | `systemctl restart telemt.service`, the only restart of the run | needed | restarted once more after the undo |
| C18 | Health wait | up to 60 s `GET /v1/health` with the key on `127.0.0.1:<port>` (on the kept listen address when it is a specific address; `127.0.0.1` for a wildcard or loopback `listen` and with `--rebind-api-listen`). The address the request comes from (the node itself) is always in the whitelist C11 writes: the generator checks it and refuses to produce the files otherwise (a client outside the whitelist gets an empty reply from telemt, curl exit 52). Exit 52 is NOT accepted here: the cutover needs the API to answer the panel's key | needed | failure = exit 4 and the undo |
| C19 | Start timer | `systemctl start mtpanel-expire.timer` | `--no-expire-timer` | stopped, disabled |
| C20 | Move the old config | `mv /etc/telemt.toml /etc/telemt.toml.legacy` (the rollback copy; delete it after 7 days). From here on the run counts as complete | needed | moved back |
| C21 | Time sync | `systemctl enable --now systemd-timesyncd.service` (a failure only warns) | `--no-system-tuning` | not undone |
| C22 | journald limits | `/etc/systemd/journald.conf.d/mtpanel.conf` root:root 0644 (`SystemMaxUse=1G`, `MaxRetentionSec=1month`); `systemctl restart systemd-journald.service` (a failure only warns) | `--no-system-tuning` | not undone |

### The shape of the new root file (`/etc/telemt/telemt.toml`)

telemt expands `include` as TEXT: the line `include = "access/access.toml"` is replaced by the content of that file
(verified in the 3.5.11 source, `docs/design/research/telemt-api.md`), and the result is one TOML document. A top-level key
written after the include line would therefore end up inside the last table of `access.toml`. Every legacy file has
such a key (`show_link = []`, before its first table). The generator keeps those keys, **byte for byte and in
order, with their comments, above the include line**:

```
show_link = []                         <- the old file's top-level keys (control line 1, node-b line 4, node-a line 6)
include = "access/access.toml"         <- the include line, no comment
[general]                              <- the old file from its first table on, minus the eight access tables
...
```

TOML allows keys before any table, so the expanded text is: the keys, then the eight access tables, then the rest of the
old file. The generator expands the result exactly like that, parses it and requires it to equal the old file plus the
intended `[server.api]` changes (keys at the root, access tables intact); otherwise it refuses to produce the files.
A file without such keys still starts with the include line. Still refused, with a message that names the key (never its
value): a top-level key before the first table that is a dotted key (`a.b = 1`) or an inline table (`k = { ... }`).
This changes only the text of the file written by C11; no other step is affected.

Not done at all: no firewall change (no nft/iptables rule, no `mtpanel-nft.service`), no sshd change, no package
installed unless the script was generated with `--install-packages` (then `apt-get install -y sudo python3-minimal curl`
for what is missing), no change to `telemt-mask-relay.socket` or `.service` (the generator refuses to name them in any
unit list), no change to any user or unit that is not named above, no change to the telemt binary.

Authoritative `telemt.toml` keys edited, all in `[server.api]` (or `[server.admin_api]` if that is the name the file uses):
`enabled`, `listen`, `whitelist`, `auth_header`, `read_only`. Plus: the eight access tables move to the include; the
first line `include = ...` is added. Nothing else.

Services restarted: `telemt.service` once (C17); `systemd-journald.service` once (C22, optional). Units stopped or disabled:
only those named by `--stop-unit` / `--disable-unit`.

### If the cutover script fails

* Before C20 (exit 1, 4, or a signal): the temporary files are removed, the previous copies of replaced files come
  back, created files and empty created directories are removed, the timer is stopped and disabled, `daemon-reload`, telemt
  is restarted once more on the old config, units stopped by C01/C02 are started again and units disabled by C01 are
  enabled again. Exit 5 means a part of this failed: the messages name the command to run by hand.
* After C20 (only the soft steps remain, or the run was interrupted): the cutover stays in place and the legacy units stay
  stopped (exit 5).
* Kept in both cases (all idempotent): the users from C03/C04, the helper, sudoers, the key, the journald file and the time
  sync setting. (Directories created by the run are removed again if they are empty.)

## The rollback script, in order

Run after the panel managed the node (see `docs/operations/migration.md`, section 8). It needs `<config>.legacy` to be the file
the panel merged into.

| Id | Step | What exactly | Optional? |
|---|---|---|---|
| R01 | Config | writes `/etc/telemt.toml` = the old file with its access tables replaced by the panel database's users (owner and mode of `.legacy`; `[server.api]` is whatever the old file had, for example `read_only = true` on the tunnel address). **Changed 2026-11-18 (content of the file, same step, same host change): every user the panel considers disabled has `[access.user_enabled] <name> = false`** (status `disabled` for any reason; an expired user too, as the panel pushes it), expiries are kept for all users, deleted users are absent. The hidden `_probe` user is left out on purpose. | needed |
| R02 | Drop-in away | `95-mtpanel-cutover.conf` is moved aside (deleted after R04) | skipped if it is not there |
| R03 | Restart | `systemctl daemon-reload`; `systemctl restart telemt.service`, the only restart | needed |
| R04 | Health wait | up to 60 s, until telemt serves the OLD config. **No change to the old API whitelist, ever** (on the real nodes it is the panel's address only, so the node itself is not in it, and telemt answers a client outside the whitelist with an EMPTY reply, curl exit 52, not 401/403). The generator checks whether the address the request comes from (the old `listen` address; `127.0.0.1` for a wildcard or loopback) is in the old whitelist (a missing `whitelist` key is telemt's default `127.0.0.0/8`). **In it:** `GET /v1/health` on the old `listen` address, 2xx, 401 or 403 is healthy. **Not in it** (or curl exits 52): healthy when `telemt.service` is active and still active after 10 s with the same MainPID, AND the old API address:port is listed by `ss -ltn` (or curl exited 52 or got any HTTP answer), AND every old MTProto listener (the `[[server.listeners]]` of the old file, or the implicit `server.port` listener) is listed by `ss -ltn`. **No old API:** the unit must stay active. Failure = exit 4 and the managed layout is put back (R01 and R02 undone, restart again) | needed |
| R05 | Cleanup | the drop-in backup is deleted | needed |
| R06 | Timer | `systemctl disable --now mtpanel-expire.timer` (the unit files stay) | skipped if the timer was never installed |
| R07 | New layout aside | `mv /etc/telemt /etc/telemt.rolled-back` (holds secrets; shred it afterwards; `.1`, `.2` suffix if it exists) **and, changed 2026-11-18, needs the host owner's yes:** `mv /etc/telemt.toml.legacy /etc/telemt.toml.legacy.rolled-back-<UTC stamp>` (`date -u +%Y%m%dT%H%M%SZ`; same directory, so owner and mode are kept; a `.1` suffix if the name exists; never deleted). Reason: the next cutover refuses while a `/etc/telemt.toml.legacy` exists that is a different file. Failure = exit 5 with the `mv` command to run by hand | `/etc/telemt` part skipped if absent; the rename always applies (the script needs `.legacy` to start) |
| R08 | Legacy units | `systemctl enable --now UNIT` for each `--start-unit` (this is what turns `telemt-access-sync.timer` back on) | skipped if none given |

Failures in R05-R08 are exit 5 with the exact command to run by hand; the node already runs the old config.

What the 2026-11-18 change of R04 added on the host (node-c rehearsal; **nothing that modifies the host**): read-only
`ss -ltn` (iproute2; the script refuses to start, exit 2, before it changes anything, when `ss` is missing and the
check that needs it applies), read-only `systemctl show -p MainPID --value telemt.service` and `systemctl is-active`, and,
as before, one `curl` per second to the old API address. It opens no connection to any MTProto listener. R01-R03 and
R05-R08 are unchanged; no new file, unit, user, rule or whitelist entry.

`rollback-node.sh --check` (changes nothing) prints the plan of THIS host: each of `R01`..`R08` as `APPLY` or `SKIP`
(drop-in present, timer installed, `/etc/telemt` present, which legacy units), the sha256 of `<config>.legacy` it
restores from (checked against the file on the node), the sha256 and the NUMBER of users of the merged file it writes
(no names, no secrets), how many of those users are disabled (`user_enabled = false`) and how many have an expiry, a line saying that `_probe` is not in the file on purpose, the R07 rename of `.legacy` (changed 2026-11-18), and which health check R04 will use for this host (the whitelisted or the unit/port/listeners one,
with the expected listeners).

### Left behind after a rollback (nothing here is removed by the script)

Users `telemt` and `mtpanel`; `/usr/local/sbin/mtpanel-node`; `/etc/sudoers.d/mtpanel`; the `authorized_keys` of `mtpanel`
(the panel can no longer be sure the forced command is wanted: remove it by hand); `/var/lib/telemt`, `/etc/mtpanel-node`;
`mtpanel-expire.service/.timer` files (disabled); `/etc/systemd/journald.conf.d/mtpanel.conf` and the timesyncd setting;
`/etc/telemt.toml.legacy.rolled-back-<stamp>` (the renamed `.legacy`, R07, secrets: delete it later); `/etc/telemt.rolled-back` (secrets: shred); the scripts themselves unless `--self-delete`. The unit
file of telemt and its other drop-ins are exactly as they were before the cutover. Never touched by either script:
`telemt-mask-relay.socket`, firewall, sshd.

## The rehearsal on node-c, what to compare

On node-c (idle, rehearsal): `--check`, read the plan with `network-agent`, run the cutover, run
the rollback, and compare: `sha256sum /etc/telemt.toml.legacy` with the pre-run value, `systemctl cat telemt.service` before
and after (the drop-in list must be identical after the rollback), `systemctl is-enabled telemt-access-sync.timer`
(`enabled` again), `ss -ltn` (same listeners incl. `127.0.0.1:8447`).
