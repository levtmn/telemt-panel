# mtpanel-node: verb reference and threat model

Source: `deploy/node/mtpanel-node` (design 10.1, 10.2). Exit codes: 0 ok; 1 failed; 2 refused (bad verb, arguments or
environment); 3 refused (precondition: not root, telemt active, missing file, busy); 4 input rejected (size, sha256
or content check; nothing written). Errors are one line `mtpanel-node: <fixed text>` and never echo the input.

## Entry points
* `mtpanel-node --ssh`: command from `$SSH_ORIGINAL_COMMAND` (printable ASCII, <= 8192 chars), `shlex.split`, no shell.
* `mtpanel-node <verb> [args]`: local, root. `--version`, `--help` are local only.
* `expire-sweep` is the only verb that does not need root (timer, uid `telemt`).
Every token must match `[A-Za-z0-9._:-]{1,64}` and then its verb pattern.

## Verbs
| Verb | Behaviour |
|---|---|
| `facts` | JSON: helper_version/sha, arch, libc, os_release, kernel, systemd_version, disk_free_bytes, listening_ports, firewall (ufw/firewalld state and 443/8443 rules), telemt_unit, telemt (layout, current_version, versions, config/prev/access sha256), python, sudo |
| `put-binary <ver> <sha>` | stdin <= 64 MiB streamed to a tmp file in `/opt/telemt/versions/<ver>/`; sha256 checked, then `setpriv ... timeout 10 <tmp> --version` must succeed, then rename to `telemt` (0755) |
| `put-config <sha>` | stdin <= 1 MiB, sha and UTF-8 TOML verified in memory; old file copied to `.prev` (not when unchanged); `root:telemt 0640` |
| `put-access <sha>` | refused unless `telemt.service` is `inactive`/`failed` (checked before and after the upload); verified bytes are written by a child run through `setpriv` as telemt (`__install-access`, internal) |
| `read-config` | root config (`/etc/telemt/telemt.toml`, else legacy `/etc/telemt.toml`) with `[access*]` tables dropped and secrets/auth_header masked |
| `install-unit` | creates directories and the lock file, writes the four units, renames a foreign `telemt.service` to `*.legacy`, `daemon-reload`, `enable mtpanel-nft`, `enable --now mtpanel-expire.timer` |
| `activate <ver>` | atomic `current -> versions/<ver>` symlink, restart, keep 3 versions (new, previous, newest other) |
| `start/stop/restart/enable/disable` | `systemctl <verb> telemt.service` |
| `status` | JSON from `systemctl show` |
| `rollback-config` | `.prev` -> `telemt.toml` (`.prev` kept), restart |
| `apply-firewall --listen-port N --mirror-port N [--mirror-ip IP]...` | renders the nft table (same text as `mtpanel.shadow.script.render_nft_conf`), `nft -c -f`, install `nft.conf` (0600), restart `mtpanel-nft`. `--listen-port` is the telemt **API** port (rules of design 1.4) |
| `journal <n>` | last n (1..500) telemt journal lines, masked |
| `expire-sweep` | see below |

There is no delete verb; the only removals are the helper's own temp files, `activate`'s pruning of old version
directories, and nothing else.

## expire-sweep (design 7.4)
Reads `[server.api]` (`listen` port, `auth_header`; alias `server.admin_api`) from `/etc/telemt/telemt.toml` and
`access.user_expirations/user_enabled/users` from `access/access.toml`. For every user except `_probe` whose expiry
`<= now` (fractions round up, so never early) and that is not `enabled=false`, it sends
`POST http://127.0.0.1:<port>/v1/users/<name>/disable` (5 s timeout, no redirects, no proxies; the header is never
printed). Names must match `[A-Za-z0-9_.-]{1,64}`, not `.`/`..`. Output: `checked N expired M disabled K errors E`
(`checked`: entries evaluated; `errors`: failed calls, unparsable expiries, invalid names); details by fixed category on
stderr. Exit 0 even with failed calls; 1 when a config cannot be read or the header cannot be sent. Limits: 2000 users
(most overdue first), 50 s wall clock, no new call with < 1 s budget left, flock (`/var/lib/telemt/mtpanel-expire.lock`;
a busy lock prints `skipped` and exits 0; an unusable lock file only warns, availability beats exclusivity).

## Threat model
* A compromised panel can run only these verbs with validated arguments; nothing is executed through a shell and no
  user-supplied string reaches a command line except version, sha256, ports and canonical IPs.
* Root writes only inside root-owned, non-group/world-writable directories (checked with `lstat`, no symlinks), always
  tmp file in the same directory + fsync + rename. Telemt-owned paths are written only by a de-privileged child.
* Uploaded binaries run only as `telemt` (`--no-new-privs`, no caps) and only after the sha256 check.
* Secrets never reach stdout/stderr: `journal`, `read-config`, `facts` and error details are masked
  (`(ee|dd)?[0-9a-f]{32,}`, `secret=\S+`, `auth_header`/`Authorization` values).
* Environment overrides exist only under `MTPANEL_NODE_ROOT` (never `/`).
* Known residual: a compromised panel can still install a malicious telemt binary (runs as `telemt` without root) and
  change the config; that is inherent in the design.
