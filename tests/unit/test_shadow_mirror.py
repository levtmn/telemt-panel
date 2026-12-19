"""``render_mirror_config``: the mandatory parameters of design 1.5, nothing else."""

# ruff: noqa: S104, S603, S607

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mtpanel.shadow.mirror import MIRROR_KINDS, render_mirror_config

NODE_IP = "198.51.100.20"


def render(kind: str, **kw: Any) -> str:
    params: dict[str, Any] = {"node_public_ipv4": NODE_IP, "mirror_listen_port": 8443}
    params.update(kw)
    return render_mirror_config(kind, **params)  # type: ignore[arg-type]


def directives(text: str) -> list[str]:
    """Config lines without comments and blanks, whitespace-normalised."""
    out = []
    for line in text.splitlines():
        code = line.split("#", 1)[0].strip()
        if code:
            out.append(re.sub(r"\s+", " ", code))
    return out


# --- HAProxy ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "needed",
    [
        "mode tcp",
        "option clitcpka",
        "clitcpka-idle 30s",
        "clitcpka-intvl 15s",
        "clitcpka-cnt 4",
        "timeout client 10m",
        "timeout server 10m",
        "timeout tunnel 10m",
    ],
)
def test_haproxy_has_every_mandatory_line(needed: str) -> None:
    assert needed in directives(render("haproxy"))


def test_haproxy_backend_is_the_node_mirror_port_with_proxy_v2_and_check() -> None:
    (server,) = [d for d in directives(render("haproxy")) if d.startswith("server ")]
    words = server.split()
    assert f"{NODE_IP}:8443" in words
    assert "send-proxy-v2" in words
    assert "check-send-proxy" in words
    assert "check" in words  # check-send-proxy only works together with `check`


def test_haproxy_listens_on_the_given_client_port() -> None:
    assert "bind :443" in directives(render("haproxy"))
    assert "bind :4443" in directives(render("haproxy", listen_port=4443))


def test_haproxy_follows_the_node_and_mirror_port() -> None:
    text = render("haproxy", node_public_ipv4="203.0.113.9", mirror_listen_port=9443)
    assert "203.0.113.9:9443" in text
    assert NODE_IP not in text
    assert "8443" not in text


# --- nginx ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "needed",
    [
        "listen 443 so_keepalive=30s:15s:4;",
        "proxy_pass 198.51.100.20:8443;",
        "proxy_protocol on;",
        "proxy_timeout 10m;",
        "proxy_socket_keepalive on;",
    ],
)
def test_nginx_has_every_mandatory_line(needed: str) -> None:
    assert needed in directives(render("nginx"))


def test_nginx_is_a_stream_block() -> None:
    d = directives(render("nginx"))
    assert d[0] == "stream {"
    assert d[1] == "server {"
    assert d[-2:] == ["}", "}"]


def test_nginx_follows_the_ports_and_node() -> None:
    text = render(
        "nginx", node_public_ipv4="203.0.113.9", mirror_listen_port=9443, listen_port=5443
    )
    assert "listen 5443 so_keepalive=30s:15s:4;" in text
    assert "proxy_pass 203.0.113.9:9443;" in text


# --- both -------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", MIRROR_KINDS)
def test_the_example_explains_itself_and_has_no_secret(kind: str) -> None:
    text = render(kind)
    head = text.split("\n\n", 1)[0]
    assert "EXAMPLE" in head
    assert "MANDATORY" in head
    assert "proxy_protocol_trusted_cidrs" in head
    assert "No secrets" in head
    assert not re.search(r"[0-9a-fA-F]{32}", text)
    assert "ee" + "0" * 32 not in text
    assert text.endswith("\n")


@pytest.mark.parametrize("kind", MIRROR_KINDS)
def test_output_is_deterministic(kind: str) -> None:
    assert render(kind) == render(kind)


def test_kinds_are_exactly_two() -> None:
    assert MIRROR_KINDS == ("haproxy", "nginx")


@pytest.mark.parametrize("kind", ["", "caddy", "HAProxy", None])
def test_unknown_kind_is_refused(kind: Any) -> None:
    with pytest.raises(ValueError, match="unknown mirror kind"):
        render(kind)


@pytest.mark.parametrize(
    "ip", ["", "nonsense", "0.0.0.0", "127.0.0.1", "224.0.0.1", "::1", "10.0.0.256"]
)
def test_bad_node_address_is_refused(ip: str) -> None:
    with pytest.raises(ValueError, match="node_public_ipv4"):
        render("haproxy", node_public_ipv4=ip)


@pytest.mark.parametrize("port", [0, 65536, -1, True, "8443", None])
def test_bad_ports_are_refused(port: Any) -> None:
    with pytest.raises(ValueError, match="mirror_listen_port"):
        render("nginx", mirror_listen_port=port)
    with pytest.raises(ValueError, match="listen_port"):
        render("nginx", listen_port=port)


@pytest.mark.parametrize("port", [1, 65535])
def test_port_boundaries(port: int) -> None:
    render("haproxy", mirror_listen_port=port, listen_port=port)


@pytest.mark.skipif(shutil.which("haproxy") is None, reason="haproxy is not installed")
def test_haproxy_accepts_the_config(tmp_path: Path) -> None:  # pragma: no cover - environment
    cfg = tmp_path / "haproxy.cfg"
    cfg.write_text(render("haproxy"))
    r = subprocess.run(
        ["haproxy", "-c", "-f", str(cfg)], capture_output=True, text=True, check=False
    )
    assert r.returncode == 0, r.stderr
