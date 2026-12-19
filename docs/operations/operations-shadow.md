# Shadow mode: runbook (design 12.2)

Goal: the new panel **observes** both production nodes through the telemt API while the old panel
keeps running unchanged. Per node: one generated script, one telemt restart, in the night window.
Nothing about users changes. Rollback is a file copy (section 8).

Everything below is run by the owner. `NODE` is the node's name in the panel (`node-a`, `node-b`).
Names in `code` that start with `mtpanel node` are built by another work package: use
`mtpanel node add --help` and `mtpanel node start --help` for their exact flags.

**The script contains every user secret** (the whole `telemt.toml`). Keep it at mode 0600, copy it
only over SSH, never paste it anywhere, delete it after the run (`--self-delete`).

## 0. Prerequisites (check each one)

| Check | Command | Expected |
|---|---|---|
| Hub reaches the node over AWG | on the hub: `awg show` | latest handshake of the node's peer is recent |
| Node tools exist | on the node: `command -v nft curl systemctl sha256sum base64` | five paths |
| GNU coreutils (the script uses `chown --reference`) | `chown --version \| head -1` | `chown (GNU coreutils) …` |
| Nothing else edits telemt.toml tonight | `systemctl list-units --all '*telemt*'` | only the units you will stop (section 2) |
| No sync run in progress (secondary) | `systemctl is-active telemt-access-sync.service` | `inactive` |
| The old panel works | open it, list users | OK (you will compare after) |

## 1. Register the node and its mirrors in the panel

1. `mtpanel node add ...` with layout `legacy`, mode `observe`, the node's public IPv4, its AWG
   address, API port 9091 and mirror port 8443 (the defaults). Do **not** start polling yet.
2. In the UI (Серверы), add every mirror as an entry point of kind `mirror` with its **source IP**
   (the address the node sees the mirror connect from). The generator reads these: they become
   `proxy_protocol_trusted_cidrs` and the mirror rule of the node firewall. No mirrors, no PROXY
   listener (the generator says so).

## 2. Generate the script (on the control host)

Copy the node's current config **and compare**:

```
ssh NODEHOST 'sudo cat /etc/telemt.toml' > telemt-NODE.toml && chmod 600 telemt-NODE.toml
ssh NODEHOST 'sudo sha256sum /etc/telemt.toml'; sha256sum telemt-NODE.toml     # must be equal
```

Primary node (old panel + notifier timer; stop the timer first, the panel second; they start in
the reverse order):

```
mtpanel shadow script node-a --telemt-toml telemt-node-a.toml \
  --stop-unit multi-telemt-panel-notify.timer --stop-unit multi-telemt-panel.service \
  --out legacy-shadow-node-a.sh
```

Secondary node (telemt-access-sync):

```
mtpanel shadow script node-b --telemt-toml telemt-node-b.toml \
  --stop-unit telemt-access-sync.timer --out legacy-shadow-node-b.sh
```

If a unit name differs on your node, take it from `systemctl list-units --all '*telemt*'`.
Optional: `--vacuum-journal` (section 7).

The command prints, and you read before going on:

* `change:` lines: exactly what is edited in `telemt.toml` (`server.api.listen`, `whitelist`,
  `general.links.show`, the mirror listener and trusted CIDRs). Anything not listed is untouched.
* `warning:` lines. Typical: *no `[[server.listeners]]` existed* (an explicit direct listener on
  `0.0.0.0:443` was added next to the mirror one; IPv6 `::` is not listened on, add it by hand if you
  serve IPv6 directly); `read_only is true` (the new panel can only observe: fine for shadow).
* `old sha256` = the checksum of the file you copied; `new sha256` = the checksum after the patch.

It refuses (exit 1, nothing written) when: `auth_header` is already set (the old panel sends no
header; clear it deliberately first), the API listens on another port than the node's `api_port`,
a listener on the mirror port is not PROXY, the file has an `include` line, or the API/links/listeners
are written as inline tables or dotted keys (rewrite them as `[server.api]` etc. first).
The script is written with mode 0600 and never overwrites a file without `--force`.

## 3. Night window: run it on the node

```
scp -p legacy-shadow-node-a.sh NODEHOST:/root/          # mode stays 0600
ssh NODEHOST
sudo bash /root/legacy-shadow-node-a.sh --check         # expect: "check passed"
sudo bash /root/legacy-shadow-node-a.sh --self-delete
echo "exit=$?"
```

What it does, in order (and prints): stops the listed units that are active; keeps
`/etc/telemt.toml.shadow-bak.<UTC stamp>` (0600); writes the patched config atomically with the
original owner and mode; installs `…/telemt.service.d/90-mtpanel-shadow.conf`
(`RUST_LOG=info,telemt::links=off`), `/etc/mtpanel-node/nft.conf` and `mtpanel-nft.service`
(enabled); `daemon-reload`; loads the nft table `inet mtpanel` (only TCP 9091 and the mirror port;
never port 22, the AWG port or `/etc/nftables.conf`); **one** `systemctl restart telemt`; polls
`http://127.0.0.1:9091/v1/health` for up to 60 s (telemt is silent for several seconds after a start);
starts the old units again. Any failure after the first change restores the exact original bytes,
removes the drop-in and the nft files and restarts telemt once more; the old units are restarted on
every exit path.

| Exit | Meaning | What to do |
|---|---|---|
| 0 | done, or `already in shadow mode` (nothing stopped, nothing restarted) | go to section 4 |
| 1 | a step failed, rolled back, old units restarted | read the `ERROR:` line, fix, run again |
| 2 | refused to start: not root, a command missing, config is a symlink, bad option | nothing changed; fix and rerun |
| 3 | `/etc/telemt.toml` is not the file the panel patched (or missing) | nothing changed; repeat section 2 with a fresh copy |
| 4 | telemt did not answer `/v1/health` in 60 s, rolled back | `journalctl -u telemt -n 80`; the old config is running again |
| 5 | a cleanup step failed (rollback or restarting an old unit) | **manual action**: the message names the exact command |

## 4. Verify (from the hub, then on the node)

```
curl -sS http://<node AWG IP>:9091/v1/health               # {"ok":true,"data":{"status":"ok",...}}
curl -sS -m 5 http://<node PUBLIC IP>:9091/v1/health        # must time out (nft + whitelist)
```

On the node:

```
ss -ltn | grep -E ':(443|8443|9091)\b'                      # 443 and 9091 (+ 8443 with mirrors)
sudo nft list table inet mtpanel                             # the two 9091 rules (+ 8443 rules)
systemctl show telemt -p Environment | grep 'telemt::links=off'
journalctl -u telemt --since '-10 min' | grep -Ec 'ee[0-9a-fA-F]{32}'     # 0: no links in the journal
systemctl is-active multi-telemt-panel.service multi-telemt-panel-notify.timer   # active active
```

Then open the old panel: list users, change nothing. It must work as before (it talks to
`127.0.0.1:9091` without a header).

## 5. Mirrors (only after the node is patched)

```
mtpanel shadow mirror node-a --kind haproxy      # or --kind nginx
```

Install the printed example on the mirror host (backend = node public IP `:8443`, PROXY v2,
keepalives and 10 min timeouts: all mandatory), test the config, reload. Links do not change.
Check with a phone: connect through the mirror; later the Наблюдение page must list the **phone's**
IP, never the mirror's.

## 6. Secondary node: does `telemt-access-sync` keep `[server.api]`? (design 12.2 step 8)

The API settings are not hot-reloaded, so a sync that overwrote them would stay invisible until the
next telemt restart. Check the **file**, not the API:

```
sudo cp -p /etc/telemt.toml /root/telemt.toml.after-shadow
sudo systemctl start telemt-access-sync.service            # force one run now
journalctl -u telemt-access-sync.service -n 50 --no-pager   # ends with success, no error
sudo diff /root/telemt.toml.after-shadow /etc/telemt.toml   # only [access.*] lines, or nothing
sudo grep -n -A6 '^\[server.api\]' /etc/telemt.toml         # listen = "0.0.0.0:9091", whitelist has 10.66.0.1/32 and 127.0.0.1/32, auth_header = ""
sudo grep -n -A3 '^\[general.links\]' /etc/telemt.toml      # show = []
sudo grep -c 'proxy_protocol = true' /etc/telemt.toml       # 1 when the node has mirrors
```

If the diff shows `[server.api]`, `[general.links]` or the listeners changed or gone: stop the timer
(`sudo systemctl stop telemt-access-sync.timer`), restore with
`sudo sh -c 'cat /root/telemt.toml.after-shadow > /etc/telemt.toml'` (keeps owner and mode), and do not
start observing this node until the sync tool merges only `[access*]`. Tell the panel's author.

## 7. The journal still holds the links

Before the patch telemt printed links (with secrets) into the journal on every reload. The patch
stops new ones; the old ones stay. To delete them run on the node
`sudo journalctl --rotate && sudo journalctl --vacuum-time=1s` (or generate the script with
`--vacuum-journal`). **This deletes all journal history of the host**, not only telemt's. Also delete
`/etc/telemt.toml.shadow-bak.*` and `/root/telemt.toml.after-shadow` after the cutover (they hold
secrets); keep them until then, they are your rollback.

## 8. Roll back by hand (also printed at the end of the script)

```
sudo sh -c 'cat /etc/telemt.toml.shadow-bak.<STAMP> > /etc/telemt.toml'   # keeps owner and mode
sudo rm -f /etc/systemd/system/telemt.service.d/90-mtpanel-shadow.conf /etc/systemd/system/mtpanel-nft.service
sudo systemctl disable mtpanel-nft.service; sudo nft delete table inet mtpanel
sudo systemctl daemon-reload; sudo systemctl restart telemt
sudo systemctl start multi-telemt-panel.service multi-telemt-panel-notify.timer   # or telemt-access-sync.timer
```

## 9. Start observing

1. `mtpanel node start node-a` (and `node-b`): the worker starts polling in `observe` mode.
2. `mtpanel import legacy --sync ...` (design 12.2 step 4); repeat it after every change in the old
   panel until the discrepancies stay at 0.
3. What the pages must show after a few minutes:
   * **Обзор**: both nodes green (poll OK, `telemt` version known); user count per node equals the legacy
     count; current connections and the total traffic move; no `node_*` alert open.
   * **Наблюдение**: 0 unexpected discrepancies (expiry differences and unknown users are listed, none
     unexplained); active IPs are real client IPs; no mirror source IP among them; devices per user plausible.
   * **Серверы**: layout `legacy`, mode `observe`, last fast poll a few seconds old.

If a node stays red: `curl http://<node AWG IP>:9091/v1/health` from the hub first (AWG, whitelist,
nft), then `journalctl -u telemt` on the node.
