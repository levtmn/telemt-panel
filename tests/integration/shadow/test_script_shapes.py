"""The script on unusual but valid telemt.toml files, byte for byte."""

from __future__ import annotations

import hashlib
import tomllib

import pytest

from tests.integration.shadow.conftest import NodeEnv, assert_no_secrets
from tests.unit.test_shadow_patch_layouts import big_file
from tests.unit.test_shadow_support import LEGACY, MIRROR, SECRET, SECRET_2, patch

INLINE = """\
[general]
use_middle_proxy = true
links = { show = "*" }
"""

SHAPES = {
    "crlf": LEGACY.replace("\n", "\r\n"),
    "bom": "﻿" + LEGACY,
    "bom-crlf": "﻿" + LEGACY.replace("\n", "\r\n"),
    "no-final-newline": LEGACY.rstrip("\n"),
    "no-api-table": LEGACY.replace(
        '[server.api]\nenabled = true\nlisten = "127.0.0.1:9091"   # local\n'
        'whitelist = ["127.0.0.1/32"]\n\n',
        "",
    ),
    "inline-tables": LEGACY
    + "\n[access.user_rate_limits]\nalice = { up_bps = 1000, down_bps = 2000 }\n"
    + "\n[access.user_max_unique_ips]\nbob = 3\n",
    "multiline-whitelist": LEGACY.replace(
        'whitelist = ["127.0.0.1/32"]',
        'whitelist = [\n  "127.0.0.1/32", # local\n  "192.0.2.0/24",\n]',
    ),
    "admin-api-alias": LEGACY.replace("[server.api]", "[server.admin_api]"),
    "existing-listeners": LEGACY
    + '\n[[server.listeners]]\nip = "0.0.0.0"\nport = 443\nannounce = "198.51.100.5"\n',
    "unicode-comments": "# комментарий\n" + LEGACY,
    "tabs-and-spaces": LEGACY.replace("enabled = true", "enabled\t=\ttrue").replace(
        "port = 443", "port   =   443"
    ),
}


@pytest.mark.parametrize("name", sorted(SHAPES))
def test_shape_is_patched_run_and_idempotent(node: NodeEnv, name: str) -> None:
    text = SHAPES[name]
    node.config.write_bytes(text.encode("utf-8"))
    rendered = node.render(text)
    r = node.run(rendered)
    assert r.returncode == 0, r.stderr
    got = node.config.read_bytes()
    assert got == patch(text, (MIRROR,)).new_text.encode("utf-8")
    assert hashlib.sha256(got).hexdigest() == rendered.new_sha256
    data = tomllib.loads(got.decode("utf-8").removeprefix("﻿"))
    api = data["server"].get("api") or data["server"]["admin_api"]
    assert api["listen"] == "0.0.0.0:9091"
    assert data["access"]["users"]["alice"] == SECRET
    (backup,) = node.backups()
    assert backup.read_bytes() == text.encode("utf-8")  # the exact bytes, BOM and CRLF included
    assert_no_secrets(r.stdout, r.stderr)
    # the second run recognises the result
    node.log.write_text("")
    again = node.run(rendered)
    assert again.returncode == 0
    assert "already in shadow mode" in again.stdout
    assert node.calls() == []


def test_a_thousand_users(node: NodeEnv) -> None:
    text = big_file(1000)
    node.config.write_bytes(text.encode())
    rendered = node.render(text)
    assert len(rendered.text) > 100_000
    r = node.run(rendered)
    assert r.returncode == 0, r.stderr
    data = tomllib.loads(node.config.read_text())
    assert len(data["access"]["users"]) == 1000
    assert data["access"]["users"]["user0999"] == f"{999:032x}"
    assert_no_secrets(r.stdout, r.stderr)
    assert node.backups()[0].read_bytes() == text.encode()


def test_a_thousand_users_roll_back_byte_for_byte(node: NodeEnv) -> None:
    text = big_file(1000)
    node.config.write_bytes(text.encode())
    r = node.run(node.render(text), env={"FAKE_CURL_FAIL": "1"})
    assert r.returncode == 4
    assert node.config.read_bytes() == text.encode()


def test_binary_garbage_in_the_config_is_still_restored_exactly(node: NodeEnv) -> None:
    """The script compares bytes, so a changed (even binary) file is simply a mismatch."""
    rendered = node.render()
    node.config.write_bytes(bytes(range(256)))
    assert node.run(rendered).returncode == 3
    assert node.config.read_bytes() == bytes(range(256))


def test_a_config_with_the_two_fake_secrets_never_prints_them(node: NodeEnv) -> None:
    for env in ({}, {"FAKE_CURL_FAIL": "1"}, {"FAKE_FAIL": "systemctl:restart*"}):
        node.write_config(LEGACY)
        r = node.run(node.render(), env=env)
        assert SECRET not in r.stdout + r.stderr
        assert SECRET_2 not in r.stdout + r.stderr


def test_inline_links_table_is_refused_by_the_generator_not_by_the_script() -> None:
    from mtpanel.shadow import ShadowPatchError, render_script

    with pytest.raises(ShadowPatchError, match="inline table"):
        render_script(
            node_name="n",
            telemt_toml=INLINE,
            hub_awg_ip="10.66.0.1",
            mirror_source_ips=(),
            mirror_listen_port=8443,
            stop_units=(),
            start_units=(),
            generated_at=1,
        )


def test_a_config_full_of_shell_syntax_is_inert(node: NodeEnv) -> None:
    """The file is embedded as base64: heredoc delimiters, $(...) and backticks are just text."""
    hostile = (
        "# MTPANEL_BLOB_END\n# MTPANEL_NFT_END\n# EOF\n# $(touch PWNED)\n# `touch PWNED2`\n"
        "# ${IFS}\n# ' \" \\ ; | & > <\n"
    )
    text = hostile + LEGACY
    node.config.write_bytes(text.encode())
    r = node.run(node.render(text))
    assert r.returncode == 0, r.stderr
    assert node.config.read_bytes() == patch(text, (MIRROR,)).new_text.encode()
    assert not list(node.root.rglob("PWNED*"))
    assert node.backups()[0].read_bytes() == text.encode()
