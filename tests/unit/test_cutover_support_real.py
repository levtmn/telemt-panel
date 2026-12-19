"""Fixtures that mirror the real node-c / node-b nodes (telemt 3.5.14, November 2026).

Not tests: shared constants and a helper that lays the unit files of such a node into the fake
root of ``tests/integration/cutover``. Every secret and key is an obvious fake.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

from tests.unit.test_cutover_support import API_AUTH, SECRET, SECRET_2, SECRET_3

#: The panel's address on the node's tunnel and the node's own tunnel address.
PANEL_TUNNEL_IP: Final = "10.99.3.222"
NODE_TUNNEL_IP: Final = "10.99.3.1"

#: A node-c-like legacy ``/etc/telemt.toml``: comments, an inline table, mask_* keys that must
#: survive byte for byte, an API on the tunnel address that is ``read_only`` and has an
#: ``auth_header``, access tables interleaved with other tables.
NODE_C_TOML: Final = f"""# /etc/telemt.toml on node-c (synthetic)
# edited by hand; the old panel only touches [access.*]

[general]
use_middle_proxy = true      # keep: the DC list is fetched
disable_colors = true        # the journal filter greps peer=
log_level = "normal"
modes = {{ classic = false, secure = false, tls = true }}

[general.links]
show = []

[server]
port = 443
proxy_protocol = false

[server.api]
enabled = true
listen = "{NODE_TUNNEL_IP}:9091"
whitelist = ["{PANEL_TUNNEL_IP}/32"]   # the panel only
auth_header = "{API_AUTH}"
read_only = true

[[server.listeners]]
ip = "0.0.0.0"
port = 443
announce = "203.0.113.7"

[censorship]
tls_domain = "node-c.example.com"
tls_domains = ["a.example.net", "b.example.net"]
mask = true
mask_host = "127.0.0.1"
mask_port = 8447

[access]
user_max_tcp_conns_global_each = 0

# users (written by the old panel)
[access.users]
alice = "{SECRET}"
bob = "{SECRET_2}"   # trailing comment
carol = "{SECRET_3}"

[timeouts]
client_handshake = 30

# expiries
[access.user_expirations]
alice = "2026-06-30T20:59:00Z"
bob = 2026-07-31T20:59:00Z

[access.user_enabled]
bob = false

[network]
prefer = 4
ipv6 = false
"""

#: The unit as ``systemctl cat telemt.service`` shows it: ExecStart with the config path only.
UNIT_MAIN: Final = """[Unit]
Description=telemt MTProto proxy
After=network-online.target telemt-mask-relay.socket

[Service]
Type=simple
ExecStart=/usr/local/bin/telemt /etc/telemt.toml
Restart=on-failure
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"""

DROPINS: Final = {
    "10-log-filter.conf": "[Service]\nLogFilterPatterns=~ee[0-9a-fA-F]{32}\n",
    "20-memory.conf": "[Service]\nMemoryHigh=300M\nMemoryMax=380M\n",
}

OTHER_UNITS: Final = {
    "telemt-mask-relay.socket": (
        "[Unit]\nDescription=mask relay\n[Socket]\nListenStream=127.0.0.1:8447\n"
        "[Install]\nWantedBy=sockets.target\n"
    ),
    "telemt-mask-relay.service": (
        "[Service]\nExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:8443\n"
    ),
    "telemt-access-sync.timer": ("[Timer]\nOnCalendar=*:0/5\n[Install]\nWantedBy=timers.target\n"),
    "telemt-access-sync.service": "[Service]\nType=oneshot\nExecStart=/bin/true\n",
}

ACCESS_SYNC_TIMER: Final = "telemt-access-sync.timer"
ACCESS_SYNC_SERVICE: Final = "telemt-access-sync.service"


def install_unit_layout(root: Path) -> dict[str, bytes]:
    """Write the unit file, its drop-ins and the neighbour units below ``root``.

    Returns every file written (path relative to ``root`` -> bytes) for exact comparisons.
    """
    unit_dir = root / "etc/systemd/system"
    written: dict[str, bytes] = {}

    def put(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        written[str(path.relative_to(root))] = text.encode("utf-8")

    put(unit_dir / "telemt.service", UNIT_MAIN)
    for name, text in DROPINS.items():
        put(unit_dir / "telemt.service.d" / name, text)
    for name, text in OTHER_UNITS.items():
        put(unit_dir / name, text)
    return written
