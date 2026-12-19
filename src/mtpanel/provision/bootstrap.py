"""Renderer of ``bootstrap-node.sh``, the root script that prepares a fresh node (design 10.4).

:func:`render_bootstrap` builds the script from ``templates/bootstrap-node.sh.tmpl`` and the shared
library ``templates/lib.sh``. Every value goes through a strict validator
(:mod:`mtpanel.provision.common`) BEFORE it reaches the text and is shell-quoted on top; text that
is embedded as a here-document (helper, sudoers, key line, journald file) is checked not to hold
its own delimiter. The script contains no secret (the PUBLIC half of the SSH key and the helper),
so it may be printed; :class:`~mtpanel.provision.common.RenderedScript` says so with
``contains_secrets = False``.

See the header of the template for what the script does and its exit codes.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Final

from mtpanel.provision.common import (
    NodeAssets,
    ProvisionError,
    RenderedScript,
    authorized_keys_line,
    bash_quote,
    check_hub_ip,
    check_node_name,
    check_port,
    check_ssh_public_key,
    comment,
    fill,
    load_node_assets,
    read_template,
    sha256_hex,
    stamp,
    sudoers_text,
    text_blob,
)

__all__ = ["BOOTSTRAP_DELIMITERS", "EXIT_CODES", "journald_text", "render_bootstrap"]

#: What the script's exit codes mean (documented in the script header and
#: docs/operations/node-bootstrap.md).
EXIT_CODES: Final = {
    0: "done, or nothing to do (the node already matched)",
    1: "a step failed",
    2: "refused to start (not root, unsupported system, no systemd, firewall, bad option)",
    3: "an existing, different authorized_keys was found; nothing changed (use --force)",
}

BOOTSTRAP_DELIMITERS: Final = (
    "MTPANEL_HELPER_END",
    "MTPANEL_SUDOERS_END",
    "MTPANEL_KEYS_END",
    "MTPANEL_JOURNALD_END",
)

#: Default proxy ports the firewall check looks at (design 10.4 step 4: 443 and 8443).
DEFAULT_FIREWALL_PORTS: Final = (443, 8443)


def journald_text() -> str:
    """The journald drop-in of design 1.4 (size and age limits)."""
    return "[Journal]\nSystemMaxUse=1G\nMaxRetentionSec=1month\n"


def render_bootstrap(
    *,
    node_name: str,
    hub_awg_ip: str,
    ssh_public_key: str,
    firewall_ports: Sequence[int] = DEFAULT_FIREWALL_PORTS,
    generated_at: int | datetime,
    assets: NodeAssets | None = None,
) -> RenderedScript:
    """Render ``bootstrap-node.sh`` for one node.

    ``hub_awg_ip`` is the control host's AWG address (the ``from=`` of the key line),
    ``ssh_public_key`` the PUBLIC half of the panel's ed25519 key. ``firewall_ports`` are the TCP
    ports an active ufw/firewalld must allow (listen port and mirror port of the node).
    Raises :class:`~mtpanel.provision.common.ProvisionError` (a ``ValueError``) for anything that
    cannot be rendered safely; messages never quote the key or the helper.
    """
    name = check_node_name(node_name)
    hub = check_hub_ip(hub_awg_ip)
    key = check_ssh_public_key(ssh_public_key)
    if isinstance(firewall_ports, str) or not firewall_ports:
        raise ProvisionError("firewall_ports must be a non-empty sequence of ports")
    ports = sorted({check_port(p, "a firewall port") for p in firewall_ports})
    when = stamp(generated_at)
    node_assets = assets if assets is not None else load_node_assets()

    helper_text = _decode_helper(node_assets.helper)
    helper_blob = text_blob(
        helper_text, "the node helper", BOOTSTRAP_DELIMITERS, require_newline=True
    )
    helper_sha = sha256_hex(helper_blob.encode("utf-8"))
    if helper_sha != node_assets.helper_sha256:  # pragma: no cover - require_newline keeps bytes
        raise ProvisionError("the node helper cannot be embedded byte for byte")
    version = node_assets.helper_version
    sudoers = text_blob(sudoers_text(), "the sudoers file", BOOTSTRAP_DELIMITERS)
    keys = text_blob(authorized_keys_line(hub, key), "the key line", BOOTSTRAP_DELIMITERS)
    journald = text_blob(journald_text(), "the journald file", BOOTSTRAP_DELIMITERS)

    values = {
        "NODE_COMMENT": comment(name),
        "GENERATED_AT": when,
        "HUB_COMMENT": comment(hub),
        "NODE_NAME": bash_quote(name),
        "HUB_IP": bash_quote(hub),
        "HELPER_SHA": bash_quote(helper_sha),
        "HELPER_VERSION": bash_quote(version),
        "FW_PORTS": bash_quote(" ".join(str(p) for p in ports)),
        "HELPER": helper_blob,
        "SUDOERS": sudoers,
        "AUTHORIZED_KEYS": keys,
        "JOURNALD": journald,
        "LIB": read_template("lib.sh").rstrip("\n"),
    }
    text = fill(read_template("bootstrap-node.sh.tmpl"), values)
    return RenderedScript(
        text=text,
        kind="bootstrap",
        script_sha256=sha256_hex(text.encode("utf-8")),
        helper_sha256=helper_sha,
        helper_version=version,
        fields={
            "node": name,
            "hub_awg_ip": hub,
            "firewall_ports": " ".join(str(p) for p in ports),
            "ssh_public_key_comment": key.split(" ", 2)[2],
        },
        contains_secrets=False,
    )


def _decode_helper(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ProvisionError("the node helper is not valid UTF-8") from None
