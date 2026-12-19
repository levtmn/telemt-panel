# Docker contract test (real sshd + sudo)

`test_node_contract.py` runs the node bootstrap script and the `mtpanel-node` helper inside a real
Debian 12 container with a real `sshd`, `sudo`, `visudo` and `useradd` (only systemd is stubbed) and
checks the security contract of design 10.1 / 10.2 and the M6 criteria:

* the forced command works for `facts` and nothing else: any other command, a shell, a pty and
  port forwarding are refused;
* injections such as `put-binary "1.0;rm -rf /"` are rejected and nothing is executed;
* the pinned host key printed by the bootstrap is the one sshd presents (and a wrong pin is refused);
* uid `telemt` cannot write `telemt.toml`, `/opt/telemt` or the helper;
* `authorized_keys`, `~mtpanel/.ssh`, the sudoers file and the helper have the documented owners and
  modes; `mtpanel` can use sudo for exactly one command;
* a second bootstrap run changes nothing.

It needs a Docker daemon the current user can use (`docker info` must work) and permission to create
a network with the subnet `10.66.0.0/24` (the same subnet as the production AWG network, so the key's
`from="10.66.0.1"` is exercised for real: the "hub" is a second container with that address). If the
subnet is taken on your machine, stop whatever uses it or set `MTPANEL_DOCKER_SUBNET` to another /24
(the test derives the hub `.1` and node `.20` addresses from it).

Without a daemon the module is **skipped**, not failed. The default `pytest` run never selects it
(`-m 'not docker'` is in `addopts`).

## Run

    .venv/bin/python -m pytest -m docker tests/docker -v

The first run builds the image `mtpanel-node-contract` (about a minute, needs network for apt). The
test removes its containers and network afterwards, also when it fails. Set `MTPANEL_DOCKER_KEEP=1`
to keep them for inspection (`docker ps -a --filter name=mtpanel-contract`).

Not covered here (needs the dev VM, `deploy/dev/deploy.sh`): a real systemd (`install-unit`, `activate`),
`install-node.sh` against the real GitHub release URL, and the telemt API (`PATCH /v1/config` fails
with EACCES because `telemt.toml` is not writable by uid telemt: asserted here at the file level).
