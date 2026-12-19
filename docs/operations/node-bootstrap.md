# Node bootstrap and install.sh

Design 10.1 and 10.4 ("Adding a server" step 3, "install.sh"). Two generated bash scripts prepare a
telemt host so that the panel can manage it over SSH, or install a whole node without the panel:

| Script | Command | Holds secrets | What it is for |
|---|---|---|---|
| `bootstrap-node.sh` | `mtpanel provision bootstrap-script NODE` | no (public key + helper only) | the root script the admin runs **once** on a fresh host; afterwards the panel does the rest (`node.check`, `node.install`) |
| `install-node.sh` | `mtpanel provision install-script NODE --telemt-toml FILE` | **yes** (node API key, `_probe` secret, every user with `--include-users`) | a stand-alone installer: bootstrap plus the pinned telemt binary, config, access file, units and firewall |

(`mtpanel node` already holds the registry commands, so the generators live in the `provision` group.)

Both are assembled from the same bash library (`src/mtpanel/provision/templates/lib.sh`) and the same
node assets (`deploy/node/mtpanel-node` and `deploy/node/units/*`, embedded with their sha256). The
helper stays the single source: the scripts embed it, they never carry a second copy of its logic.

## Adding a server (what the admin does)

1. Bring up AWG, fill in the node form in the panel (name, public IPv4, AWG address, TLS domain, ports).
2. Generate and review the script, then run it on the fresh host as root:

       mtpanel provision bootstrap-script NODE --out bootstrap-node.sh
       scp bootstrap-node.sh root@HOST:        # or paste it
       ssh root@HOST 'bash bootstrap-node.sh --self-delete'

   The key, the hub address (`net.hub_awg_ip`) and the ports come from the panel; `--ssh-public-key-file`
   and `--hub-awg-ip` override them. Without `--out` the script is printed to stdout (it has no secret).
3. The script prints the SSH host key and the helper version:

       host_key: ssh-ed25519 AAAA...
       host_key_fingerprint: SHA256:...
       helper_version: 1.0.0

   Paste `host_key` into the node form **before** the first connection. The panel connects only to a
   pinned key (never trust on first use); a changed key is an explicit "re-pin" with an audit entry.
4. The panel runs `node.check` (`facts`). From here the flows of design 10.4 apply.

## What bootstrap-node.sh does

In this order, each step idempotent:

1. **Refuses** (exit 2, nothing changed): not root; not Debian/Ubuntu (`ID` of `/etc/os-release` must be
   `debian` or `ubuntu`; derivatives are refused); no systemd as init; an **active ufw or firewalld that
   does not allow the proxy ports** (the node's listen and mirror ports, normally 443 and 8443; the
   message says which command opens them); a symlinked or non-regular `authorized_keys`. (A python3
   older than 3.11 is refused too, but only after the packages step, because python3 may just have been
   installed there.)
2. **Packages** (apt, only what is missing): `sudo`, `python3-minimal`, `nftables`, `openssh-server`,
   `systemd-timesyncd` (not when chrony/ntp/ntpsec/openntpd or timesyncd already runs) and the journald
   limits `/etc/systemd/journald.conf.d/mtpanel.conf` (`SystemMaxUse=1G`, `MaxRetentionSec=1month`).
3. **Users:** `telemt` (system user, `/usr/sbin/nologin`) and `mtpanel` (system user, `/bin/sh`: sshd runs
   a forced command through the user's shell, so a `nologin` shell would break it; the account has no
   password, is unlocked for key logins only, and is confined by the key options and by sudoers).
4. **`~mtpanel/.ssh/authorized_keys`** (`root:root 0644`, directory `root:root 0755`, home `root:root
   0755`: the account cannot change its own key) with exactly

       restrict,from="<hub awg ip>",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" ssh-ed25519 AAAA... mtpanel@control

   An existing, **different** file is never overwritten silently: the script prints a unified diff and
   exits with status 3 before changing anything. Review it, then run again with `--force` (the old file
   is kept as `authorized_keys.mtpanel-prev`).
5. **`/etc/sudoers.d/mtpanel`** (`root:root 0440`): written to a temp file next to the final one (its
   name contains a dot, so sudo ignores it), checked with `visudo -cf`, then renamed. A failing check
   leaves the previous file (or none) in place; there is never a broken sudoers file.

       Defaults!/usr/local/sbin/mtpanel-node env_keep += "SSH_ORIGINAL_COMMAND"
       mtpanel ALL=(root) NOPASSWD: /usr/local/sbin/mtpanel-node --ssh

6. **The helper** `/usr/local/sbin/mtpanel-node` (`root:root 0755`): embedded in a here-document with a
   quoted delimiter, written to a temp file, its sha256 verified against the value computed by the
   generator, then renamed. A damaged or truncated script installs nothing (exit 1).
7. **Layout of design 1.4:** `/etc/telemt` (`root:telemt 0750`), `/etc/telemt/access` and
   `/var/lib/telemt` (`telemt:telemt 0700`), `/etc/mtpanel-node` (`root:root 0700`), `/opt/telemt` and
   `/opt/telemt/versions` (`root:root 0755`), the lock file `/etc/telemt/telemt.toml.lock`
   (`telemt:telemt 0600`).
8. Prints the host key, its fingerprint, `helper_version` and `helper_sha256`, then the list of changes.

Running it again is safe: **"nothing changed"** and exit 0 when the host already matches; modes and owners
that drifted are repaired and reported.

Options: `--check` (preflight only), `--force` (replace a different `authorized_keys`), `--self-delete`
(remove the script after a successful run), `--help`. Exit codes: 0 done / nothing to do, 1 a step
failed, 2 refused, 3 an existing different `authorized_keys`.

Updating the helper later means running a freshly generated bootstrap script again (design 10.2).

## install-node.sh

    mtpanel provision install-script NODE --telemt-toml node-a.toml --out install-node.sh
    # or: --stdout (explicit; it holds secrets), --include-users access.toml

`node-a.toml` is the root `telemt.toml` rendered by the panel for this node (first line exactly
`include = "access/access.toml"`, no `[access*]` tables, `[server.api]` with the key). The command checks
it and never echoes it.

On top of everything the bootstrap does, the installer:

* downloads **only** `https://github.com/telemt/telemt/releases/download/<version>/telemt-<arch>-linux-musl.tar.gz`
  (`<arch>` is `x86_64` or `aarch64`, from `uname -m`), over TLS 1.2+, 64 MiB limit, redirects followed by
  hand and only to `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`
  (five hops at most, every hop checked);
* verifies the archive's sha256 against the value embedded at generation time **before** extracting;
  the archive must hold exactly one regular file called `telemt` and no unsafe member name; the binary is
  checked to run as `telemt` (`--version`, 10 s limit) and installed as
  `/opt/telemt/versions/<version>/telemt`; `/opt/telemt/current` is created when missing and left alone
  when it points elsewhere (the panel switches versions with `activate`);
* writes `/etc/telemt/telemt.toml` (`root:telemt 0640`, the previous file kept as `.prev`) and, **only
  when it does not exist**, `/etc/telemt/access/access.toml` (`telemt:telemt 0600`); an existing
  `access.toml` is never touched (the telemt API owns it after the first start, design 1.4);
* installs `telemt.service`, `mtpanel-nft.service`, `mtpanel-expire.service/.timer` and the node firewall
  table `/etc/mtpanel-node/nft.conf` (the same text the helper's `apply-firewall` renders), enables and
  starts them, and waits up to 60 s for `GET /v1/health` (the API key goes to curl through stdin);
* refuses a host with a telemt unit that is not managed by mtpanel (a legacy install: use the cutover,
  `docs/operations/migration.md`);
* does not restart telemt on a re-run that changes nothing; it restarts it when the binary, the config or
  the unit changed.

**The access file.** By default it holds only `_probe` (all eight tables declared, as telemt needs); the
reconciler then fills in the users. `--include-users FILE` embeds a complete `access.toml` instead:
**the script then carries every user secret**. The command warns about it; treat the script like the
access file itself (mode 0600, copy over SSH, run once, delete it, never paste it anywhere).

The version and the archive digests come from `--version` / `--sha256 ARCH=HEX` or, by default, from
`settings.telemt.pinned_version` and the `telemt_releases` table. The script is always written with mode
0600 (`--out`), never over an existing file without `--force`, and printed only with an explicit
`--stdout`. Exit codes of the script: 0, 1 a step failed, 2 refused, 3 different `authorized_keys`,
4 telemt did not become healthy (the files stay in place).

## Safety properties

* Every value that reaches bash (node name, hub address, ports, the public key, version, digests) passes a
  strict validator first and is shell-quoted on top; texts embedded as here-documents (helper, config,
  access file, units) are checked not to contain their own delimiter line, NUL or CR. No user-supplied
  string reaches a shell at run time.
* The public key is accepted only as one `ssh-ed25519` line that decodes to the ed25519 wire format; options,
  other key types and private keys are refused.
* The test seams of the scripts (`MTPANEL_PROVISION_ROOT`, `MTPANEL_PROVISION_EUID`) have no effect
  unless a root prefix is set; without it `PATH` is fixed and the real uid decides.
* Nothing the scripts print contains a secret: the API key is sent to curl through stdin, the config and
  the access file are never echoed, and the generator output lists digests only.

## Tests

* `tests/unit/test_provision_*.py`: validators with hostile inputs, golden contents of both scripts,
  `bash -n` (and shellcheck when installed), the CLI.
* `tests/integration/provision/`: both scripts executed for real in a fake root with stub tools (idempotence,
  the exact `authorized_keys` line, the sudoers temp-file + `visudo` flow, refusals, checksum failures,
  redirects, hostile archives, `--self-delete`).
* `tests/docker/`: the contract test against a real sshd and sudo (needs Docker):
  `pytest -m docker tests/docker`, see `tests/docker/README.md`.
