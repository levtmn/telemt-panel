"""Review: hostile values in every interpolated parameter never reach bash as code."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.cutover.conftest import NodeEnv, assert_no_secrets
from tests.unit.test_cutover_support import LEGACY

HOSTILE_KEY = "k$(touch PWN_KEY)`touch PWN_TICK`'q' #x!%$HOME"
HOSTILE_NAME = "n$(touch PWN_NAME)\n`touch PWN_NAME2`'\"; touch PWN_NAME3 #"
HOSTILE_PATH = "/etc/te st'q\"$(touch PWN_PATH)`touch PWN_PATH2`;x/telemt.toml"


def test_hostile_key_name_and_config_path_are_inert(
    node: NodeEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.chdir(work)
    legacy = node.root / HOSTILE_PATH.lstrip("/")
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(LEGACY.encode())
    rendered = node.render(
        LEGACY, api_auth=HOSTILE_KEY, node_name=HOSTILE_NAME, config_path=HOSTILE_PATH
    )
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr
    assert list(work.glob("PWN*")) == []
    assert list(node.root.rglob("PWN*")) == []
    assert Path(str(legacy) + ".legacy").read_bytes() == LEGACY.encode()
    assert not legacy.exists()
    # the key reached the curl config on stdin exactly, not interpreted
    stdin = (node.state / "curl.stdin").read_text()
    assert f'header = "Authorization: {HOSTILE_KEY}"' in stdin
    assert_no_secrets(result.stdout, result.stderr, extra=[HOSTILE_KEY])


def test_hostile_values_in_the_rollback_script_are_inert(
    node: NodeEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.chdir(work)
    legacy = node.root / HOSTILE_PATH.lstrip("/")
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(LEGACY.encode())
    assert node.run(node.render(LEGACY, config_path=HOSTILE_PATH)).returncode == 0
    rendered = node.render_rollback(LEGACY, node_name=HOSTILE_NAME, config_path=HOSTILE_PATH)
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr
    assert list(work.glob("PWN*")) == []
    assert list(node.root.rglob("PWN*")) == []
    assert legacy.exists()


@pytest.mark.parametrize("variant", ["crlf", "bom", "bom_crlf", "no_final_newline"])
def test_legacy_file_byte_shapes_pass_the_sha_check_and_survive_a_rollback(
    node: NodeEnv, variant: str
) -> None:
    text = LEGACY
    if "crlf" in variant:
        text = text.replace("\n", "\r\n")
    if "bom" in variant:
        text = "﻿" + text
    if variant == "no_final_newline":
        text = text.rstrip("\n")
    node.write_legacy(text)
    assert node.run(node.render(text)).returncode == 0
    assert node.legacy_saved.read_bytes() == text.encode()
    result = node.run(node.render_rollback(text))
    assert result.returncode == 0, result.stderr
    merged = node.legacy.read_bytes()
    assert merged.startswith(b"\xef\xbb\xbf") == ("bom" in variant)
    assert (b"\r\n" in merged) == ("crlf" in variant)
