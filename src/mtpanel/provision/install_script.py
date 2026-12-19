"""Renderer of ``install-node.sh``, the stand-alone installer of a node (design 10.4 "install.sh").

:func:`render_install_script` assembles the script from the SAME bash library and node assets as
the bootstrap script (:mod:`mtpanel.provision.bootstrap`) plus ``templates/install-node.sh.tmpl``.
It embeds

* the pinned telemt version and the sha256 of each release asset (the script downloads ONLY from
  the fixed GitHub release URL and verifies the digest before extracting anything);
* the root ``telemt.toml`` (rendered by the panel; checked here: the ``include`` line, no
  ``access`` tables, the API listen port and key) and the ``access.toml`` (all eight tables;
  only ``_probe`` unless ``include_users``), the node firewall table and the unit files.

Security
--------
* The script ALWAYS holds a secret (the node's API key inside the config, the ``_probe`` secret
  in the access file, every user secret with ``include_users``): ``contains_secrets`` is true,
  ``text`` is hidden from ``repr``, callers write it with mode 0600 and never print it without an
  explicit request. Digests and warnings never contain a value of the config.
* Every value that reaches bash is validated, then shell-quoted; embedded texts are here-documents
  with a quoted delimiter, checked not to contain it.
* The script never overwrites an existing ``access.toml`` (the telemt API owns it after the first
  start); the header and ``docs/operations/node-bootstrap.md`` say so.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Final

from mtpanel.cutover.layout import ACCESS_TABLES, INCLUDE_LINE
from mtpanel.provision.bootstrap import BOOTSTRAP_DELIMITERS, journald_text
from mtpanel.provision.common import (
    NodeAssets,
    ProvisionError,
    RenderedScript,
    authorized_keys_line,
    bash_quote,
    check_arch,
    check_hub_ip,
    check_node_name,
    check_port,
    check_sha256,
    check_ssh_public_key,
    check_version,
    comment,
    fill,
    load_node_assets,
    read_template,
    sha256_hex,
    stamp,
    sudoers_text,
    text_blob,
)
from mtpanel.shadow.script import render_nft_conf

__all__ = [
    "INSTALL_DELIMITERS",
    "PROBE_USERNAME",
    "default_access_toml",
    "render_install_script",
]

PROBE_USERNAME: Final = "_probe"

INSTALL_DELIMITERS: Final = (
    *BOOTSTRAP_DELIMITERS,
    "MTPANEL_CONFIG_END",
    "MTPANEL_ACCESS_END",
    "MTPANEL_NFT_END",
    "MTPANEL_UNIT_TELEMT_END",
    "MTPANEL_UNIT_NFT_END",
    "MTPANEL_UNIT_EXPIRE_SERVICE_END",
    "MTPANEL_UNIT_EXPIRE_TIMER_END",
)

_SECRET_RE: Final = re.compile(r"[0-9a-fA-F]{32}")
_USERNAME_RE: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_API_AUTH_MIN: Final = 16
_API_AUTH_MAX: Final = 128
_LISTEN_RE: Final = re.compile(r"[0-9.]{7,15}:([0-9]{1,5})")
_INCLUDE_LINE_RE: Final = re.compile(r"^include\b", re.MULTILINE)


def default_access_toml(probe_secret: str) -> str:
    """The default ``access.toml``: all eight tables, ``_probe`` as the only user (design 10.4)."""
    if not isinstance(probe_secret, str) or not _SECRET_RE.fullmatch(probe_secret):
        raise ProvisionError("the _probe secret must be 32 hex digits")
    parts = [f'[access.users]\n{PROBE_USERNAME} = "{probe_secret}"\n']
    parts += [f"[access.{name}]\n" for name in ACCESS_TABLES if name != "users"]
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Input checks
# ---------------------------------------------------------------------------


def _parse(text: str, what: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise ProvisionError(f"{what} is not valid TOML") from None


def _check_api_auth(value: object) -> str:
    ok = (
        isinstance(value, str)
        and _API_AUTH_MIN <= len(value) <= _API_AUTH_MAX
        and value == value.strip()
        and all(0x20 <= ord(c) <= 0x7E for c in value)
        and '"' not in value
        and "\\" not in value
    )
    if not ok or not isinstance(value, str):
        raise ProvisionError(
            f"[server.api] auth_header must be {_API_AUTH_MIN}..{_API_AUTH_MAX} printable ASCII "
            "characters without edge whitespace, quotes or backslashes"
        )
    return value


def inspect_root_config(text: str) -> tuple[int, int, str]:
    """``(proxy port, API port, API key)`` of the panel-rendered root ``telemt.toml``.

    Refuses a file that does not start with the exact ``include`` line (design 10.3), has another
    ``include`` line, holds ``access`` tables (they belong in ``access.toml``), or lacks the API
    section. Messages never quote the file.
    """
    if not text.startswith(INCLUDE_LINE + "\n"):
        raise ProvisionError(
            f"the config must start with the exact line {INCLUDE_LINE} (no comment before it)"
        )
    if len(_INCLUDE_LINE_RE.findall(text)) != 1:
        raise ProvisionError("the config must have exactly one include line")
    data = _parse(text, "the config")
    if "access" in data:
        raise ProvisionError(
            "the root config must not hold [access] tables (they go in access.toml)"
        )
    server = data.get("server")
    api = server.get("api") if isinstance(server, dict) else None
    if not isinstance(server, dict) or not isinstance(api, dict):
        raise ProvisionError("the config has no [server.api] section")
    match = _LISTEN_RE.fullmatch(str(api.get("listen", "")))
    if match is None:
        raise ProvisionError("[server.api] listen must look like 0.0.0.0:9091")
    api_port = check_port(int(match.group(1)), "the API port")
    proxy_port = check_port(server.get("port"), "[server] port")
    return proxy_port, api_port, _check_api_auth(api.get("auth_header"))


def inspect_access(text: str, *, include_users: bool) -> int:
    """Validate ``access.toml`` and return the number of users it declares.

    All eight tables must be present. Without ``include_users`` the only user allowed is
    ``_probe``; with it every user must have a name and a 32-hex secret of the usual shape.
    """
    data = _parse(text, "the access file")
    tables = data.get("access")
    if set(data) != {"access"} or not isinstance(tables, dict):
        raise ProvisionError("the access file must hold only [access.*] tables")
    if set(tables) != set(ACCESS_TABLES) or not all(isinstance(v, dict) for v in tables.values()):
        raise ProvisionError("the access file must declare all eight access tables")
    users = tables["users"]
    for name, secret in users.items():
        if not _USERNAME_RE.fullmatch(name) or not isinstance(secret, str):
            raise ProvisionError("the access file holds a malformed user entry")
        if not _SECRET_RE.fullmatch(secret):
            raise ProvisionError("the access file holds a user secret that is not 32 hex digits")
    if not include_users:
        extra = set(users) - {PROBE_USERNAME}
        if extra or set(users) != {PROBE_USERNAME}:
            raise ProvisionError(
                "without include_users the access file must hold only the _probe user"
            )
        for name, table in tables.items():
            if name != "users" and set(table) - {PROBE_USERNAME}:
                raise ProvisionError("without include_users no other user may appear in a table")
    return len(users)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_install_script(
    *,
    node_name: str,
    hub_awg_ip: str,
    ssh_public_key: str,
    telemt_toml: str,
    access_toml: str,
    version: str,
    tar_sha256: Mapping[str, str],
    mirror_cidrs: tuple[str, ...] = (),
    mirror_port: int | None = None,
    include_users: bool = False,
    generated_at: int | datetime,
    assets: NodeAssets | None = None,
) -> RenderedScript:
    """Render ``install-node.sh`` (see the module docstring).

    ``tar_sha256`` maps an architecture (``x86_64``, ``aarch64``) to the sha256 of that release
    asset. ``mirror_cidrs`` / ``mirror_port`` feed the node firewall table; the ports an active
    ufw/firewalld must allow are the proxy port of the config and, with mirrors, the mirror port.
    Raises :class:`~mtpanel.provision.common.ProvisionError` for anything that cannot be rendered
    safely; messages never quote the config, the access file or the key.
    """
    name = check_node_name(node_name)
    hub = check_hub_ip(hub_awg_ip)
    key = check_ssh_public_key(ssh_public_key)
    ver = check_version(version)
    if not isinstance(tar_sha256, Mapping) or not tar_sha256:
        raise ProvisionError("tar_sha256 must map at least one architecture to a digest")
    shas = {
        check_arch(arch): check_sha256(sha, f"the sha256 for {arch}")
        for arch, sha in tar_sha256.items()
    }
    when = stamp(generated_at)
    node_assets = assets if assets is not None else load_node_assets()

    proxy_port, api_port, api_auth = inspect_root_config(telemt_toml)
    users = inspect_access(access_toml, include_users=include_users)
    fw_ports = [proxy_port]
    if mirror_cidrs:
        fw_ports.append(check_port(mirror_port, "the mirror port"))
    try:
        nft_text = render_nft_conf(
            hub_awg_ip=hub,
            api_port=api_port,
            mirror_cidrs=list(mirror_cidrs),
            mirror_port=mirror_port if mirror_cidrs and mirror_port is not None else 0,
        )
    except ValueError as exc:
        raise ProvisionError(f"the firewall table cannot be rendered: {exc}") from None

    delimiters = INSTALL_DELIMITERS
    helper_blob = text_blob(
        node_assets.helper.decode("utf-8", errors="strict"),
        "the node helper",
        delimiters,
        require_newline=True,
    )
    helper_sha = sha256_hex(helper_blob.encode("utf-8"))
    if helper_sha != node_assets.helper_sha256:  # pragma: no cover - require_newline keeps bytes
        raise ProvisionError("the node helper cannot be embedded byte for byte")
    config_blob = text_blob(telemt_toml, "the config", delimiters)
    access_blob = text_blob(access_toml, "the access file", delimiters)
    nft_blob = text_blob(nft_text, "the firewall table", delimiters)
    units = {
        key_: text_blob(
            node_assets.units[file], f"the unit {file}", delimiters, require_newline=True
        )
        for key_, file in (
            ("UNIT_TELEMT", "telemt.service"),
            ("UNIT_NFT", "mtpanel-nft.service"),
            ("UNIT_EXPIRE_SERVICE", "mtpanel-expire.service"),
            ("UNIT_EXPIRE_TIMER", "mtpanel-expire.timer"),
        )
    }
    asset_entries = " ".join(bash_quote(f"{arch}:{sha}") for arch, sha in sorted(shas.items()))

    values = {
        "NODE_COMMENT": comment(name),
        "GENERATED_AT": when,
        "VERSION_COMMENT": comment(f"{ver} ({', '.join(sorted(shas))})"),
        "USERS_COMMENT": comment(
            f"{users} - ALL users, secrets included" if include_users else "_probe only"
        ),
        "NODE_NAME": bash_quote(name),
        "HUB_IP": bash_quote(hub),
        "HELPER_SHA": bash_quote(helper_sha),
        "HELPER_VERSION": bash_quote(node_assets.helper_version),
        "FW_PORTS": bash_quote(" ".join(str(p) for p in sorted(set(fw_ports)))),
        "TELEMT_VERSION": bash_quote(ver),
        "ASSET_SHAS": asset_entries,
        "API_PORT": str(api_port),
        "API_AUTH": bash_quote(api_auth),
        "CONFIG_SHA": bash_quote(sha256_hex(config_blob.encode("utf-8"))),
        "ACCESS_SHA": bash_quote(sha256_hex(access_blob.encode("utf-8"))),
        "NFT_SHA": bash_quote(sha256_hex(nft_blob.encode("utf-8"))),
        "HELPER": helper_blob,
        "SUDOERS": text_blob(sudoers_text(), "the sudoers file", delimiters),
        "AUTHORIZED_KEYS": text_blob(authorized_keys_line(hub, key), "the key line", delimiters),
        "JOURNALD": text_blob(journald_text(), "the journald file", delimiters),
        "CONFIG": config_blob,
        "ACCESS": access_blob,
        "NFT": nft_blob,
        "LIB": read_template("lib.sh").rstrip("\n"),
        **units,
    }
    text = fill(read_template("install-node.sh.tmpl"), values)
    warnings = [
        "the script contains the API key of the node and the access file: mode 0600, copy it "
        "over SSH, run it once, delete it (--self-delete)"
    ]
    if include_users:
        warnings.append(
            f"the access file carries the secrets of {users} users; an existing "
            "access.toml on the node is never overwritten"
        )
    return RenderedScript(
        text=text,
        kind="install",
        script_sha256=sha256_hex(text.encode("utf-8")),
        helper_sha256=helper_sha,
        helper_version=node_assets.helper_version,
        fields={
            "node": name,
            "hub_awg_ip": hub,
            "telemt_version": ver,
            "architectures": ",".join(sorted(shas)),
            "api_port": str(api_port),
            "proxy_port": str(proxy_port),
            "users": str(users),
            "config_sha256": sha256_hex(config_blob.encode("utf-8")),
            "access_sha256": sha256_hex(access_blob.encode("utf-8")),
        },
        contains_secrets=True,
        warnings=tuple(warnings),
    )
