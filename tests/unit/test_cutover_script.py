"""``mtpanel.cutover.script``: renderer validation, embedded data, the links-unchanged proof."""

from __future__ import annotations

import base64
import re
from pathlib import Path

import pytest

from mtpanel.cutover.script import (
    DROPIN_NAME,
    EXIT_CODES,
    CutoverError,
    NodeAssets,
    load_node_assets,
    render_dropin,
    render_rollback_script,
    render_script,
    sudoers_text,
)
from tests.integration.cutover.conftest import FAKE_ASSETS
from tests.unit.test_cutover_support import (
    API_AUTH,
    HUB,
    LEGACY,
    SECRET,
    SECRET_2,
    SSH_KEY,
    declared,
    load,
    merged,
)

NODE_DIR = Path(__file__).parents[2] / "deploy" / "node"


def render(**kw: object):  # type: ignore[no-untyped-def]
    params: dict[str, object] = {
        "node_name": "node-a",
        "telemt_toml": LEGACY,
        "hub_awg_ip": HUB,
        "api_auth": API_AUTH,
        "ssh_public_key": SSH_KEY,
        "telemt_bin": "/usr/local/bin/telemt",
        "generated_at": 1_800_000_000,
        "assets": FAKE_ASSETS,
    }
    params.update(kw)
    return render_script(**params)  # type: ignore[arg-type]


def blob(text: str, name: str) -> bytes:
    m = re.search(rf"cat <<'MTPANEL_{name}_END'\n(.*?)\nMTPANEL_{name}_END\n", text, re.S)
    assert m
    return base64.b64decode(m.group(1).replace("\n", ""))


def test_merged_embedded_config_equals_legacy_except_api_and_include() -> None:
    r = render()
    root = blob(r.text, "ROOT").decode()
    access = blob(r.text, "ACCESS").decode()
    expected = declared(load(LEGACY))
    expected["server"]["api"] = {
        "enabled": True,
        "listen": "0.0.0.0:9091",
        "whitelist": [f"{HUB}/32", "127.0.0.1/32"],
        "auth_header": API_AUTH,
        "read_only": False,
    }
    assert merged(root, access) == expected
    assert root.startswith('include = "access/access.toml"\n')


def test_links_inputs_unchanged_listeners_ports_domains_secrets() -> None:
    r = render()
    m = merged(blob(r.text, "ROOT").decode(), blob(r.text, "ACCESS").decode())
    old = load(LEGACY)
    assert m["server"]["port"] == old["server"]["port"]
    assert m["server"]["listeners"] == old["server"]["listeners"]
    assert m["censorship"] == old["censorship"]
    assert m["access"]["users"] == old["access"]["users"]


def test_digests_match_the_embedded_data() -> None:
    import hashlib

    r = render()
    assert r.old_sha256 == hashlib.sha256(LEGACY.encode()).hexdigest()
    assert r.root_sha256 == hashlib.sha256(blob(r.text, "ROOT")).hexdigest()
    assert r.access_sha256 == hashlib.sha256(blob(r.text, "ACCESS")).hexdigest()
    assert r.helper_sha256 == hashlib.sha256(FAKE_ASSETS.helper).hexdigest()
    assert blob(r.text, "HELPER") == FAKE_ASSETS.helper
    for sha in (r.old_sha256, r.root_sha256, r.access_sha256, r.helper_sha256):
        assert f"'{sha}'" in r.text or sha in r.text


def test_header_documents_every_exit_code_and_the_secrets() -> None:
    head = render().text.split("set -euo pipefail")[0]
    assert "THIS FILE CONTAINS USER SECRETS" in head
    for code in EXIT_CODES:
        assert re.search(rf"^#\s+{code}\s", head, re.M), code
    assert set(EXIT_CODES) == {0, 1, 2, 3, 4, 5}


def test_repr_hides_the_text_and_flags_secrets() -> None:
    r = render()
    assert r.contains_secrets is True
    assert SECRET not in repr(r)
    assert API_AUTH not in repr(r)


def test_warnings_and_changes_have_no_secrets() -> None:
    r = render(stop_units=["a.service"], start_units=[])
    blob_ = "\n".join(r.warnings + r.changes)
    assert SECRET not in blob_
    assert API_AUTH not in blob_
    assert SECRET_2 not in blob_
    assert any("stopped but never started" in w for w in r.warnings)
    assert any("ONLY when the script fails" in w for w in r.warnings)


def test_start_units_default_to_the_reversed_stop_units() -> None:
    r = render(stop_units=["a.service", "b.timer"])
    assert "START_UNITS=(b.timer a.service)" in r.text
    assert "STOP_UNITS=(a.service b.timer)" in r.text


def test_install_packages_flag() -> None:
    assert "INSTALL_PACKAGES=1" in render(install_packages=True).text
    assert "INSTALL_PACKAGES=0" in render().text


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "short",
        "x" * 129,
        " leading-space-0123456789",
        'quo"te-0123456789abc',
        "back\\sl-0123456789a",
        "nl\n0123456789abcdef",
        "é" * 20,
    ],
)
def test_bad_api_auth_refused_without_echo(bad: str) -> None:
    with pytest.raises(CutoverError) as info:
        render(api_auth=bad)
    assert bad.strip() == "" or bad not in str(info.value)


@pytest.mark.parametrize(
    "key",
    [
        "",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 comment",
        'command="x" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYEXAMPLEKEYEXAMPLEKEY c',
        SSH_KEY + "\n" + SSH_KEY,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYEXAMPLEKEYEXAMPLEKEY bad comment here",
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYEXAMPLEKEYEXAMPLEKEY c" evil',
    ],
)
def test_bad_ssh_keys_refused(key: str) -> None:
    with pytest.raises(CutoverError, match="SSH public key"):
        render(ssh_public_key=key)


def test_ssh_key_without_comment_gets_a_default() -> None:
    r = render(ssh_public_key=SSH_KEY.rsplit(" ", 1)[0] + "\n")
    assert "AAAAIEXAMPLEKEYEXAMPLEKEYEXAMPLEKEYEXAMPLEKEY mtpanel@control" in r.text


@pytest.mark.parametrize(
    "bad",
    ["relative/telemt", "/with space/telemt", "/a;b", "/a$(x)", "/a/../b", "/x/", "/a//b", ""],
)
def test_bad_binary_paths_refused(bad: str) -> None:
    with pytest.raises(CutoverError):
        render(telemt_bin=bad)


def test_bad_rw_paths_refused() -> None:
    with pytest.raises(CutoverError):
        render(read_write_paths=["/a b"])


@pytest.mark.parametrize("unit", ["x", "x y.service", "$(id).service", "a;b.service", ""])
def test_bad_units_refused(unit: str) -> None:
    with pytest.raises(ValueError, match="unit name"):
        render(stop_units=[unit])
    with pytest.raises(ValueError, match="unit name"):
        render(telemt_unit=unit)


def test_a_single_string_as_units_is_refused() -> None:
    with pytest.raises(TypeError):
        render(stop_units="a.service")


@pytest.mark.parametrize("port", [0, -1, 65536, True, "9091"])
def test_bad_ports_refused(port: object) -> None:
    with pytest.raises(ValueError, match="port"):
        render(api_port=port)


def test_managed_layout_config_path_refused() -> None:
    with pytest.raises(CutoverError, match="managed layout"):
        render(config_path="/etc/telemt/telemt.toml")


def test_bad_node_name_refused() -> None:
    with pytest.raises(CutoverError):
        render(node_name="  ")


def test_hostile_node_name_is_quoted_and_commented_safely() -> None:
    r = render(node_name="a'; rm -rf / #\nid")
    assert "readonly NODE_NAME='a'\"'\"'; rm -rf / #\nid'" in r.text
    head = r.text.split("set -euo")[0]
    assert "\nid" not in head


def test_layout_errors_become_cutover_errors_without_the_file() -> None:
    with pytest.raises(CutoverError) as info:
        render(telemt_toml=f'include = "x"\n[server]\nk = "{SECRET}"\n')
    assert SECRET not in str(info.value)


def test_naive_generated_at_refused() -> None:
    from datetime import datetime

    with pytest.raises(ValueError, match="timezone"):
        render(generated_at=datetime(2026, 1, 1))


def test_dropin_text_exact() -> None:
    text = render_dropin("/opt/telemt/telemt", ["/srv/x"])
    assert text.splitlines()[2:] == [
        "[Service]",
        "User=telemt",
        "Group=telemt",
        "WorkingDirectory=/var/lib/telemt",
        "ExecStart=",
        "ExecStart=/opt/telemt/telemt /etc/telemt/telemt.toml",
        "Environment=RUST_LOG=info,telemt::links=off",
        "AmbientCapabilities=CAP_NET_BIND_SERVICE",
        "ReadWritePaths=/etc/telemt/access /etc/telemt/telemt.toml.lock /var/lib/telemt /srv/x",
    ]
    assert DROPIN_NAME == "95-mtpanel-cutover.conf"


def test_sudoers_equals_the_shipped_example() -> None:
    example = (NODE_DIR / "examples" / "sudoers-mtpanel.example").read_text()
    shipped = [ln for ln in example.splitlines() if ln and not ln.startswith("#")]
    ours = [ln for ln in sudoers_text().splitlines() if ln and not ln.startswith("#")]
    assert ours == shipped


def test_authorized_keys_line_has_the_example_shape() -> None:
    example = (NODE_DIR / "examples" / "authorized_keys.example").read_text()
    shipped = next(ln for ln in example.splitlines() if ln and not ln.startswith("#"))
    prefix = shipped.split(" ssh-ed25519 ")[0]
    assert render().text.count(prefix) == 1


def test_real_node_assets_load_and_match_the_shipped_files() -> None:
    assets = load_node_assets(NODE_DIR)
    assert assets.helper == (NODE_DIR / "mtpanel-node").read_bytes()
    assert assets.expire_service == (NODE_DIR / "units/mtpanel-expire.service").read_text().rstrip(
        "\n"
    )
    assert assets.expire_timer == (NODE_DIR / "units/mtpanel-expire.timer").read_text().rstrip("\n")
    r = render(assets=assets)
    assert blob(r.text, "HELPER") == assets.helper
    assert "[Unit]" in r.text
    assert "OnCalendar=*:*:05" in r.text


def test_default_assets_come_from_the_checkout() -> None:
    assert load_node_assets().helper.startswith(b"#!/usr/bin/env python3")


def test_missing_or_bad_assets(tmp_path: Path) -> None:
    with pytest.raises(CutoverError, match="cannot read the node assets"):
        load_node_assets(tmp_path)
    (tmp_path / "units").mkdir()
    (tmp_path / "mtpanel-node").write_bytes(b"not a helper")
    for n in ("mtpanel-expire.service", "mtpanel-expire.timer"):
        (tmp_path / "units" / n).write_text("# Managed by mtpanel-node install-unit\n")
    with pytest.raises(CutoverError, match="node helper"):
        load_node_assets(tmp_path)
    (tmp_path / "mtpanel-node").write_bytes(b"#!/usr/bin/env python3\nHELPER_VERSION = 1\n")
    (tmp_path / "units" / "mtpanel-expire.timer").write_text("[Timer]\n")
    with pytest.raises(CutoverError, match="managed unit"):
        load_node_assets(tmp_path)


def test_env_override_of_the_assets_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MTPANEL_NODE_ASSETS_DIR", str(tmp_path))
    with pytest.raises(CutoverError):
        load_node_assets()


def test_unit_texts_embedded_are_the_assets() -> None:
    r = render(
        assets=NodeAssets(
            b"#!/usr/bin/env python3\nHELPER_VERSION=1\n",
            "# Managed by mtpanel-node install-unit\n[A]",
            "# Managed by mtpanel-node install-unit\n[B]",
        )
    )
    assert "\n[A]\nMTPANEL_SERVICE_END\n" in r.text
    assert "\n[B]\nMTPANEL_TIMER_END\n" in r.text


# --- rollback renderer ---------------------------------------------------------


def test_rollback_render_validation() -> None:
    kw: dict[str, object] = {
        "node_name": "n",
        "legacy_toml": LEGACY,
        "access_toml": "[access.users]\n",
        "generated_at": 1,
    }
    ok = render_rollback_script(**kw)  # type: ignore[arg-type]
    assert ok.contains_secrets
    assert SECRET not in repr(ok)
    with pytest.raises(CutoverError):
        render_rollback_script(**{**kw, "node_name": " "})  # type: ignore[arg-type]
    with pytest.raises(CutoverError):
        render_rollback_script(**{**kw, "access_toml": "[server]\nport=1\n"})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unit name"):
        render_rollback_script(**{**kw, "start_units": ["bad unit"]})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="port"):
        render_rollback_script(**{**kw, "api_port": 0})  # type: ignore[arg-type]


def test_rollback_header_exit_codes_and_digests() -> None:
    r = render_rollback_script(
        node_name="n", legacy_toml=LEGACY, access_toml="[access.users]\n", generated_at=1
    )
    head = r.text.split("set -euo pipefail")[0]
    for code in range(6):
        assert re.search(rf"^#\s+{code}\s", head, re.M), code
    assert r.legacy_sha256 in r.text
    assert r.merged_sha256 in r.text
    assert any("worker" in w for w in r.warnings)
