# Node helper (`mtpanel-node`)

Single-file Python 3.11+ stdlib script that runs on every telemt node (design 10.1, 10.2, 1.4, 7.4).
Verb reference and threat model: `docs/operations/node-helper.md`.

| Path | Purpose |
|---|---|
| `mtpanel-node` | the helper; install as `/usr/local/sbin/mtpanel-node` (`root 0755`) |
| `units/` | `telemt.service`, `mtpanel-nft.service`, `mtpanel-expire.service`, `mtpanel-expire.timer` (byte-identical to the templates embedded in the helper; a test compares them) |
| `examples/sudoers-mtpanel.example` | `/etc/sudoers.d/mtpanel` |
| `examples/authorized_keys.example` | forced-command key line |

## Test-only environment overrides

Honoured **only** when `MTPANEL_NODE_ROOT` is set (an absolute directory, never `/`); in production none of
them has any effect.

| Variable | Meaning |
|---|---|
| `MTPANEL_NODE_ROOT` | prefix for every path |
| `MTPANEL_NODE_UID_CHECK=0` | skip the "must be root" check |
| `MTPANEL_NODE_SYSTEMCTL`, `_SETPRIV`, `_NFT`, `_JOURNALCTL`, `_TIMEOUT`, `_UFW`, `_FIREWALL_CMD` | command paths |
| `MTPANEL_NODE_NOW` | virtual clock (epoch seconds) for expire-sweep |
| `MTPANEL_NODE_API_URL` | telemt API base URL (http loopback only) |
| `MTPANEL_NODE_SWEEP_BUDGET`, `_HTTP_TIMEOUT` | sweep wall-clock budget / per-call timeout (seconds) |
| `MTPANEL_NODE_LOCK_WAIT`, `_STDIN_TIMEOUT` | operation-lock wait / stdin read limit (seconds) |
| `MTPANEL_NODE_TELEMT_UID`, `_TELEMT_GID` | ids used instead of the `telemt` user lookup |
| `MTPANEL_NODE_HUB_IP`, `_AWG_IFACE` | nft hub address / interface |

Tests: `.venv/bin/python -m pytest -o addopts="" tests/unit/test_node_helper_*.py tests/integration/node_helper`.
