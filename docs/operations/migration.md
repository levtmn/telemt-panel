# Cutover night and rollback: runbook (design 12.3, 12.4)

The owner runs this. It moves the production nodes from the old single-file layout (`/etc/telemt.toml`
edited by the old panel, `telemt-admin` and `telemt-access-sync`) to the managed layout (`/etc/telemt/telemt.toml` +
`access/access.toml` written by the telemt API), one telemt restart per node. Listeners, ports, domains and
secrets do not change, so **every user link stays the same**.

**Every host-level change the scripts make, in order, with the flags that skip the optional ones, is listed in
[`cutover-host-changes.md`](cutover-host-changes.md). That is the document `network-agent` approves once.**
Each script prints the same list for the host it runs on with `--check`.

`NODE` is the node's name in the panel (`node-c`, `node-b`, `node-a`, `control`; the examples below say
`node-a` for a node whose old panel runs on the node itself and `node-b` for one that pulls with
`telemt-access-sync`). Commands on the control host are `mtpanel ...`; commands on a node are run there as root.

## Staged order (owner decision 2026-11-17)

All four nodes run telemt 3.5.14. node-c, node-b and node-a belong to `network-agent`, who approves the host
changes once (the document above). `telemt-panel` (the old Flask panel) is already stopped.

| Stage | When | What | Gate to the next stage |
|---|---|---|---|
| 1. node-c, rehearsal | now | Full run on node-c: `--check`, cutover, panel `managed`, smoke test, **then the rollback script**, then the cutover again. node-c is idle (no front, no user traffic), so users that lag behind control there harm nobody. | the rollback restored everything (`cutover-host-changes.md`, last section: config bytes, drop-in list, `telemt-access-sync.timer` enabled again, listeners incl. `127.0.0.1:8447`); the cutover works the second time; the findings are fixed in the scripts |
| 2. the panel takes over trials | before the night | A separate package: the panel creates trial users itself; `telemt-trial` is then retired. | the panel's trial flow works on node-c |
| 3. node-b, node-a, control | **one night window** | `mtpanel import legacy --sync` from control one last time right before the first conversion; then node-b, node-a, and control last, together with freezing `telemt-admin`, `telemt-admin-notify.timer` and `telemt-trial` (kept stopped as the rollback). | the smoke test of section 7 on all nodes |

Between the steps check, on the node and in the panel: `systemctl is-active telemt` (active); the listeners
(`ss -ltn`) are the ones from before; `journalctl -u telemt --since '-5 min' | grep -Ec 'ee[0-9a-fA-F]{32}'` is 0;
`systemctl is-enabled` of every frozen timer is `disabled`; the panel shows the node `layout=managed`, polls green and
**0 unexpected discrepancies** before the next node is started. Never start the next node while the previous one is
unconfirmed.

### Source of truth during a staged cutover

* **Until the night of stage 3, `telemt-admin` on control stays the source of truth** for users: they are created,
  renewed and deleted there. node-c (managed from stage 1) may lag behind it, because it carries no traffic. Do not
  create users in the panel for the nodes that are not converted yet.
* Right before the conversions of stage 3 start, the panel re-imports from control one last time:
  `mtpanel import legacy ... --sync` (section 2), so the panel's database equals what control has at that moment. The
  copies of `telemt.toml` that the generators check byte for byte are taken at the same moment, with the old panel
  and `telemt-trial` already frozen (no writer is left between the copy and the cutover).
* **From that night on the panel is the only place where users are created, renewed and deleted.** `telemt-admin`,
  `telemt-admin-notify.timer` and `telemt-trial` are frozen that night and kept stopped (not deleted): they are the
  rollback. Nothing may write `/etc/telemt.toml` of a converted node any more.

## 0. Preconditions (check each one; do not start otherwise)

| Check | How | Expected |
|---|---|---|
| Shadow mode finished (`docs/operations/operations-shadow.md`) | panel pages Обзор and Наблюдение | both nodes `layout=legacy`, `mode=observe`, polls green for days |
| **0 unexpected discrepancies** | Наблюдение, "Неожиданные" | 0 (expected ones are listed and understood) |
| Time window | `TZ=Europe/Moscow date` | between **00:30 and 23:30 MSK**; the cutover must not cross 23:59 (expiry cut) |
| Backups are fresh | `mtpanel backup list` | a backup from today, `age`-encrypted |
| Both nodes reachable over AWG | on the hub: `awg show` | recent handshakes |
| A phone to test with | | connects through all 4 entry points before the night |
| The node has what the script needs | on the node: `command -v sudo python3 curl visudo systemctl runuser useradd usermod getent id sha256sum base64`; `python3 -c 'import sys; print(sys.version_info[:2])'` | all found, python >= 3.11 (or generate the script with `--install-packages`) |
| The binary of the old unit | on the node: `systemctl cat telemt \| grep ExecStart` | note the path (`TELEMT_BIN`). The new drop-in runs `<binary> /etc/telemt/telemt.toml` and **drops every other argument**: the script now refuses (exit 2, nothing changed) unless the effective `ExecStart` is exactly `<binary> <config>` (node-c and node-b: `/usr/local/bin/telemt /etc/telemt.toml`). If the unit needs `Environment=`/`ExecStartPre=` for the config, stop and ask. Other drop-ins of the unit (`LogFilterPatterns=`, `MemoryHigh=`/`MemoryMax=`) stay as they are |
| Nothing else names `/etc/telemt.toml` | on the node: `systemctl cat telemt \| grep -n 'telemt.toml'`; `grep -l 'Path\(Modified\|Changed\)=/etc/telemt.toml' /etc/systemd/system/*.path` | only the unit's own `ExecStart`. A drop-in `Exec*` line or a `.path` unit on the old path would fail after `C20`: the script refuses in `--check` (exit 2, nothing changed) and names it. Fix: prefix the command with `-` or remove the line; `systemctl disable --now` the `.path` unit (control: `chown-config.conf`, `telemt-toml-chown.path`). See `docs/operations/cutover-host-changes.md` |
| The mask relay | on the node: `systemctl is-active telemt-mask-relay.socket`; `ss -ltn \| grep 8447` | active, listening on `127.0.0.1:8447`; the scripts never touch it and the generator refuses to name it |
| The API address | `grep -A6 '^\[server.api\]' /etc/telemt.toml` (as root) | node-c/node-b/node-a: `listen` is the node's tunnel address. By default the script KEEPS it (and adds the panel's address to the whitelist); use `--rebind-api-listen` only for a node whose API is not reachable from the panel today (it binds `0.0.0.0:<api port>`). control (API on `127.0.0.1`) keeps `127.0.0.1` |
| The panel's SSH public key | control host | an `ssh-ed25519 ...` line in a file (`panel.pub`) |
| Nothing relative or foreign in the config | the generator prints `warning:` lines | read them (relative `tls_front_dir` now resolves against `/var/lib/telemt`) |

## 1. Freeze the old panel (design 12.3 step 1)

Per stage. A node that pulls (`telemt-access-sync`, node-c/node-b/node-a) needs nothing by hand: generate its script with
`--disable-unit telemt-access-sync.timer --stop-unit telemt-access-sync.service` and the script stops and disables
them (the rollback enables the timer again). Writers on the primary (control, stage 3 only, when the night starts):

```
sudo systemctl disable --now telemt-admin-notify.timer telemt-admin.service telemt-trial.service   # control
sudo systemctl is-active telemt-panel.service                                                     # already inactive
# (old Flask panel units, if any: multi-telemt-panel-notify.timer multi-telemt-panel.service)
# remove the telemt-access-export key from authorized_keys of the primary (keep a copy of the line)
```

Check: `systemctl is-active telemt-admin.service telemt-admin-notify.timer telemt-trial.service telemt-access-sync.timer`
prints `inactive` (or `unknown`). Keep the files: they are the rollback. (The generated script for control can also
list them: `--stop-unit telemt-admin-notify.timer --stop-unit telemt-admin.service --stop-unit telemt-trial.service`;
then they are started again if the script fails.)

## 2. Import fresh copies (step 2)

```
ssh NODEHOST 'sudo cat /etc/telemt.toml' > telemt-NODE.toml && chmod 600 telemt-NODE.toml
ssh NODEHOST 'sudo sha256sum /etc/telemt.toml'; sha256sum telemt-NODE.toml        # must be equal
scp ... users_meta.json notification_log.jsonl config.toml  (from the primary, 0600)
mtpanel import legacy --telemt-toml telemt-node-a.toml --meta users_meta.json \
  --notify-log notification_log.jsonl --old-config config.toml --dry-run          # read the report
mtpanel import legacy ... --sync                                                    # apply
```

The report must show no blocking error. These `telemt-NODE.toml` copies are the files the cutover scripts
check byte for byte (the old panel is frozen, so they cannot change any more).

## 3. API key of each node

One random key per node. **A node without a stored API key (the generator warns "the panel has no API key stored for this node") gets one generated and stored BEFORE its script is generated**: node-a and control needed it. Store it in the panel and keep the file for the generator:

```
openssl rand -hex 32 > node-a.auth && chmod 600 node-a.auth
mtpanel node set-api-auth node-a --stdin < node-a.auth
```

(The script embeds the key only because you pass `--api-auth-file`. Without it the generator refuses.)
The generator compares the file with the key stored for the node (needs the master key, as for any `mtpanel node` command) and refuses a different key: a script that installs another key than the panel holds would leave the node unreachable for the panel. It only warns when no key is stored yet or the stored one cannot be opened.

## 4. Generate the scripts (step 3)

Primary:

```
mtpanel cutover script node-a --telemt-toml telemt-node-a.toml \
  --api-auth-file node-a.auth --ssh-public-key-file panel.pub \
  --telemt-bin /usr/local/bin/telemt \
  --stop-unit multi-telemt-panel-notify.timer --stop-unit multi-telemt-panel.service \
  --out cutover-node-a.sh
```

Secondary that pulls with `telemt-access-sync` (the real layout of node-c and node-b), API-only managed mode:

```
mtpanel cutover script node-c --telemt-toml telemt-node-c.toml \
  --api-auth-file node-c.auth --telemt-bin /usr/local/bin/telemt \
  --disable-unit telemt-access-sync.timer --stop-unit telemt-access-sync.service \
  --no-ssh-provisioning --no-system-tuning --out cutover-node-c.sh
```

Options: `--read-write-path DIR` (telemt must write there, repeatable), `--install-packages`,
`--start-unit` (units started again **only if the script fails**; default: the stop units reversed),
`--config-path`, `--telemt-unit`, `--hub-awg-ip`, and the host-change flags of
[`cutover-host-changes.md`](cutover-host-changes.md): `--disable-unit UNIT` (disable and stop; enabled again on
failure), `--no-ssh-provisioning` (no user `mtpanel`, sudoers, forced-command key or `/etc/mtpanel-node`; then
`--ssh-public-key-file` is not needed), `--no-expire-timer`, `--no-system-tuning`, `--rebind-api-listen`.
Defaults are unchanged: without a flag the script does everything listed there. The command prints, and you read:

* `users moved to access/access.toml: N`: must equal the user count in the old panel;
* `change:` lines (what was moved, `[server.api]` keys set) and `warning:` lines;
* `legacy sha256` = the sha of the copy you imported; `new root sha256`.

Top-level keys before the first `[table]` of the old file (every real node has `show_link = []` there) are fine:
telemt expands `include` as text, so a key written after the include line would land inside an `[access.*]`
table. The generator therefore writes those keys, byte for byte, **above** the `include` line of the new root file
(root keys may precede any table); a file without such keys still starts with the include line. The result is
verified by expanding the include as text and parsing it.

It refuses (exit 1, nothing written) for a file with an `include`, a top-level key before the first table that is a
dotted key (`a.b = 1`) or an inline table (`k = { ... }`) (move it into a `[table]` or write a plain `key = value`),
`access` written inline or with dotted keys, `[server.api]` inline, an existing `--out` file (use `--force`), and
so on; the message says what to fix. Run it again after the fix.

## 5. Run on the node (night window)

```
scp -p cutover-node-a.sh NODEHOST:/root/
ssh NODEHOST
sudo bash /root/cutover-node-a.sh --check          # prints the plan for THIS host, expect: "check passed"
sudo bash /root/cutover-node-a.sh --self-delete
echo "exit=$?"
```

`--check` prints every step of `cutover-host-changes.md` as `APPLY` or `SKIP` for this host (which users and units
exist, which files would be replaced, which unit files of telemt stay); `network-agent` reviews exactly this output.
It changes nothing. A real run prints the same plan first.

What it does, in order, with **one** telemt restart (the authoritative list with owners and modes is
`cutover-host-changes.md`; this paragraph is a summary): checks the sha of `/etc/telemt.toml` and the `ExecStart`; disables/stops the
listed units; creates the users `telemt` and `mtpanel`, installs the helper (`/usr/local/sbin/mtpanel-node`), the
sudoers file (checked with `visudo`), and the forced-command `authorized_keys` line
(`restrict,from="<hub>",command="sudo -n ... --ssh"`); writes `/etc/telemt/telemt.toml` (root:telemt 0640,
`include` line after the old file's top-level keys, `[server.api]` with the key, `read_only=false`, whitelist hub +
127.0.0.1 + the address the health check comes from),
`/etc/telemt/access/access.toml` (telemt:telemt 0600, all 8 tables), the lock file, `/var/lib/telemt`
(0700); installs the drop-in `95-mtpanel-cutover.conf` (`User=telemt`, `ExecStart=<binary>
/etc/telemt/telemt.toml`, `AmbientCapabilities`, `WorkingDirectory`, `ReadWritePaths`, `RUST_LOG`) and the
`mtpanel-expire` units; `daemon-reload`; restarts telemt; waits up to 60 s for `GET /v1/health` on
`127.0.0.1` with the key; starts `mtpanel-expire.timer`; moves `/etc/telemt.toml` to
`/etc/telemt.toml.legacy`; sets up timesyncd and the journald limits (warnings only). Any failure before
the move puts everything back (the old file, no drop-in, no new files), restarts telemt once more and
starts the legacy units. A failure or an interruption (ssh dropped) AFTER the move leaves the cutover in place, keeps the
legacy units stopped and exits 5.

| Exit | Meaning | What to do |
|---|---|---|
| 0 | done, or `already cut over` (nothing changed) | step 6 |
| 1 | a step failed; rolled back; legacy units started | read the `ERROR:` line, fix, run again |
| 2 | refused to start: not root, a command/binary/unit missing, symlinked config, unknown option, a different `.legacy` file exists | nothing changed; fix and rerun |
| 3 | `/etc/telemt.toml` is not the imported file (or missing) | nothing changed; repeat steps 2 and 4 |
| 4 | no `/v1/health` in 60 s; rolled back | `journalctl -u telemt -n 80`; the old config runs again |
| 5 | a cleanup step failed | **manual action**: the message names the exact command |

The legacy units named by `--stop-unit` stay stopped after a success (they were frozen in step 1). Verify on
the node:

```
systemctl is-active telemt mtpanel-expire.timer                 # active active
sudo ls -l /etc/telemt /etc/telemt/access                         # root:telemt 0750 / telemt:telemt 0700
ss -ltn | grep -E ':(443|8443|9091)\b'                            # same listeners as before
curl -s -H "Authorization: $(cat node-a.auth)" http://127.0.0.1:9091/v1/health     # on the node
journalctl -u telemt --since '-5 min' | grep -Ec 'ee[0-9a-fA-F]{32}'               # 0
```

The links of the users did not change: open one in a phone (it keeps working from the first second).

## 6. Observe, then manage (steps 4-5)

1. `mtpanel node set-api-auth` is already done; the worker polls the node in `observe`. Wait for a few full
   polls (a minute or two). **0 unexpected discrepancies.** The expected ones are printed as a list:
   `expire_disable N`, `probe_create 1`, `limits_clear K`.
2. Confirm the list in the panel: the node becomes `mode=managed`. The first mutation is a POST of the
   hidden `_probe` user: it checks the write path (lock, rename, permissions, `read_only`). If it fails the
   node returns to `observe` with an alert; fix and retry. Then the confirmed set is executed (mass-change
   guard approval). **The count of mutations must equal the confirmed set exactly.**

## 7. Smoke test (step 6)

* create a test user in the panel: it appears on both nodes within 10 s (`/v1/users` or Устройства);
* a phone connects through all 4 entry points;
* delete the test user: it disappears from both nodes;
* no mirror address among the active IPs (only real client IPs);
* L1/L2 from the probe, if it is deployed.

## 7b. The old trial history (cutover night, after `telemt-trial` is stopped)

So that nobody gets a second trial, the panel imports the old service's history. On control take a consistent copy
of the old database (the service is stopped; `.backup` also folds its WAL in), then run the import as a **dry run**
first and `--apply` only when the numbers are right. The pepper (the old service's secret) is printed on the host and
piped to the command; it is never written to a file, an argument or the environment:

```
sqlite3 /opt/telemt-trial/trials.sqlite ".backup '/var/lib/mtpanel/legacy-trial.db'" && chown mtpanel:mtpanel /var/lib/mtpanel/legacy-trial.db
sudo python3 -c 'import tomllib;print(tomllib.load(open("/opt/telemt-trial/config.toml","rb"))["app"]["pepper"])' | mtpanel trial import-legacy --db /var/lib/mtpanel/legacy-trial.db --pepper-stdin
sudo python3 -c 'import tomllib;print(tomllib.load(open("/opt/telemt-trial/config.toml","rb"))["app"]["pepper"])' | mtpanel trial import-legacy --db /var/lib/mtpanel/legacy-trial.db --pepper-stdin --apply
shred -u /var/lib/mtpanel/legacy-trial.db
```

(`--db` is the copy of `/opt/telemt-trial/trials.sqlite`, never the live file.) The report has counts only:
`new`, `already known`, `skipped` with the reason per row (`no e-mail hash`, `unusable created time`,
`unusable expires time`), and, for the rows that still have their address, how many old hashes match the canonical
address with this pepper (all of them should; a `do not` count means a wrong pepper). Both time forms of the old
database are read (`created` an integer, `expires` RFC 3339 text such as `2026-11-16T12:07:38Z`). The e-mail is
compared in the old service's canonical form (lower case; `+tag` dropped; for `gmail.com` and `googlemail.com`
no dots and the domain `gmail.com`), also for the panel's own trials, but mail is sent to the address as typed.

## 8. Rollback (design 12.4)

### Before step 6.2 (the panel did not manage the node yet)

On the node (the script already did this automatically for exit 1/4; by hand otherwise):

```
sudo mv /etc/telemt.toml.legacy /etc/telemt.toml
sudo rm -f /etc/systemd/system/telemt.service.d/95-mtpanel-cutover.conf
sudo systemctl disable --now mtpanel-expire.timer; sudo systemctl daemon-reload
sudo systemctl restart telemt
sudo systemctl enable --now multi-telemt-panel.service multi-telemt-panel-notify.timer   # or telemt-access-sync.timer
```

### After the panel managed the node (users changed in the DB)

1. **Switch the node to observe, then stop the worker**, before any old timer starts. On the control VM:

   ```
   mtpanel node switch-observe node-a      # BEFORE the rollback script runs; always allowed, idempotent
   sudo systemctl stop mtpanel-worker
   ```

   An observed node is never written to, so nothing the panel does can reach the node while it is being put back.
   **If you forget** (node-c re-test, 2026-11-18): the node answers the next write with `403 read_only` (the old
   config usually has a read-only API), or its health reports `read_only`. The panel then switches the node back
   to `observe` by itself (audit actor `worker`, reason «узел вернулся к старой схеме или API только для
   чтения»), raises ONE critical alert `node_not_writable` («Узел больше не принимает изменения (откат или API
   только для чтения)»), stops sending anything to it and claims no drift fixes. Nothing was lost, but the alert
   (and, until then, `expiry_not_enforced`) is noise you can avoid. A later cutover and `mtpanel node
   switch-managed` clears the alert; the reconciler's wait for that node is forgotten when its mode changes, so
   the confirmed changes go out at once.
2. Export the database in the old formats: `mtpanel cutover export-legacy --out export/` writes
   `export/access.toml` and `export/users_meta.json` (0600) and prints only counts (it refuses to touch either
   file when one exists, unless `--force`). (`users_meta.json`
   goes to the old panel's data directory; the sent-reminder flags are set so the old notifier does not
   mail expired users.)
3. Per node, copy the node's `.legacy` file and generate the rollback script, which merges the exported
   users into it:

   ```
   ssh NODEHOST 'sudo cat /etc/telemt.toml.legacy' > legacy-node-a.toml && chmod 600 legacy-node-a.toml
   mtpanel cutover rollback-script node-a --legacy-file legacy-node-a.toml \
     --start-unit multi-telemt-panel.service --start-unit multi-telemt-panel-notify.timer \
     --out rollback-node-a.sh
   scp -p rollback-node-a.sh NODEHOST:/root/
   sudo bash /root/rollback-node-a.sh --check && sudo bash /root/rollback-node-a.sh --self-delete
   ```

   `rollback-node-a.sh --check` prints the plan for this host and changes nothing: every step `R01`..`R08` as
   `APPLY` or `SKIP`, the sha256 of the `.legacy` file it restores from (checked), the sha256 of the merged result
   and its number of users, how many of them are disabled and how many have an expiry (counts only, never
   names or secrets), and which health check R04 will use. Send that output to
   `network-agent` for the approval of the rollback steps (`cutover-host-changes.md`).

   The script writes the merged file as `/etc/telemt.toml` (owner and mode of the `.legacy` file), removes the
   drop-in, restarts telemt **once**, waits up to 60 s for telemt to serve the OLD config (R04), disables
   `mtpanel-expire.timer`, moves `/etc/telemt` to `/etc/telemt.rolled-back`, renames `/etc/telemt.toml.legacy` to
   `/etc/telemt.toml.legacy.rolled-back-<UTC stamp>` (R07, changed 2026-11-18: a later cutover refuses while a
   `.legacy` file exists, and this one is a different file; it is renamed in the same directory with owner and
   mode kept, never deleted) and enables the legacy units. A new cutover after a rollback therefore needs no
   manual step.

   **What is in the merged file (R01).** Every user the panel pushes to a managed node, in the same state:
   `user_enabled.<name> = false` for every user the panel considers disabled (status `disabled` for any reason,
   and an expired user, which the panel disables on the node as well), the expiry of every user that has one
   (disabled and expired ones included), no deleted users. The one difference is the hidden `_probe` user: it is
   **left out on purpose**, because the old panel knows nothing about it and a rollback must not carry the
   panel's own probe user back. `--check` and `rollback-script` print the counts (users, disabled, with expiry)
   so you can compare them with the panel before you run it.
   **R04, the health check, never touches the old API whitelist** (`[server.api] whitelist` of the old file is the
   panel's address only on the real nodes, so the node itself is not in it, and telemt answers a client outside
   the whitelist with an EMPTY reply, curl exit 52, not 401/403). It depends on whether the address the check comes
   from (the old `listen` address, `127.0.0.1` for a wildcard) is in the old whitelist:

   * **in it:** `GET /v1/health` on the old `listen` address; 2xx, 401 or 403 is healthy;
   * **not in it** (or a curl exit 52, or an unreadable whitelist): healthy when `telemt.service` is active and
     stays active for 10 s with the same main PID, the old API address:port is listening (`ss -ltn`, or curl said
     exit 52 or answered) AND the old MTProto listeners (from `[[server.listeners]]` or the implicit
     `server.port` listener of the old file) are listening again (`ss -ltn`); nothing connects to them;
   * **the old file has no API:** the unit must stay active.

   A dead unit, a closed API port, a missing listener or a restarting unit is not healthy: exit 4 and the managed
   layout is put back, as before. Exit codes: 0 done / already rolled back; 1 failed before telemt was healthy
   (managed layout restored); 2 refused (also: `ss` missing when the check that needs it applies); 3 `.legacy` is not
   the file given to the generator; 4 not healthy in 60 s (managed layout restored); 5 a cleanup step failed
   (manual action).
4. Copy `export/users_meta.json` to the old panel and start it. Check the user list.

Afterwards shred `/etc/telemt.rolled-back`, the exported files and the scripts.

## 9. After 7 days without incident (step 7)

* on the control host: `shred -u telemt-*.toml users_meta.json notification_log.jsonl config.toml *.auth
  cutover-node-*.sh rollback-node-*.sh`; `rm -r export/` after shredding its files;
* on each node: `sudo shred -u /etc/telemt.toml.legacy /etc/telemt.toml.shadow-bak.*`;
  `sudo rm -f /root/telemt.toml.after-shadow`;
* the old panel: remove its service, uid, `/etc/sudoers.d/telemt-panel`, the Caddy site;
* optionally `journalctl --rotate && journalctl --vacuum-time=1s` (deletes ALL journal history).

M6 later adopts the binary and the unit under panel management (one restart, combined with the first
rollout).
