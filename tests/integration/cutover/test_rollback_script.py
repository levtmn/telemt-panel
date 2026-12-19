"""rollback-node.sh (design 12.4) against a fake node that was cut over first."""

from __future__ import annotations

import hashlib
import re
import stat

import pytest

from tests.integration.cutover.conftest import NodeEnv, assert_no_secrets
from tests.unit.test_cutover_support import LEGACY, SECRET, SECRET_2, load


@pytest.fixture
def cut_over(node: NodeEnv) -> NodeEnv:
    assert node.run(node.render()).returncode == 0
    node.log.write_text("")
    return node


def started_units(node: NodeEnv) -> list[str]:
    return [
        c for c in node.tool_calls("systemctl") if c.startswith("systemctl enable --now legacy")
    ]


def test_rollback_happy_path(cut_over: NodeEnv) -> None:
    node = cut_over
    rendered = node.render_rollback()
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr + result.stdout
    assert node.restarts() == 1
    data = load(node.legacy.read_text())
    assert data["access"]["users"] == {"alice": SECRET, "zed": SECRET_2}
    assert hashlib.sha256(node.legacy.read_bytes()).hexdigest() == rendered.merged_sha256
    assert not node.dropin.exists()
    assert not (node.dropin.parent / (node.dropin.name + ".rollback-bak")).exists()
    assert not node.etc_telemt.exists()
    assert (node.root / "etc" / "telemt.rolled-back" / "telemt.toml").exists()
    # R07: the .legacy copy is renamed (never deleted), so a new cutover finds no leftover
    assert not node.legacy_saved.exists()
    (aside,) = node.legacy_aside
    assert re.fullmatch(r"telemt\.toml\.legacy\.rolled-back-\d{8}T\d{6}Z", aside.name)
    assert aside.read_text() == LEGACY
    assert "systemctl disable --now mtpanel-expire.timer" in node.calls()
    assert started_units(node) == [
        "systemctl enable --now legacy-panel.service",
        "systemctl enable --now legacy-notify.timer",
    ]
    assert_no_secrets(result.stdout, result.stderr)


def test_rollback_keeps_owner_and_mode_of_the_legacy_file(cut_over: NodeEnv) -> None:
    node = cut_over
    node.legacy_saved.chmod(0o640)
    assert node.run(node.render_rollback()).returncode == 0
    assert stat.S_IMODE(node.legacy.stat().st_mode) == 0o640
    (aside,) = node.legacy_aside  # R07 keeps owner and mode of the renamed copy
    assert stat.S_IMODE(aside.stat().st_mode) == 0o640


def test_rollback_sha_mismatch_exit_3(cut_over: NodeEnv) -> None:
    node = cut_over
    rendered = node.render_rollback()
    node.legacy_saved.write_text(LEGACY + "# changed\n")
    before = node.snapshot()
    result = node.run(rendered)
    assert result.returncode == 3
    assert node.snapshot() == before
    assert node.restarts() == 0


def test_rollback_missing_legacy_copy_exit_3(cut_over: NodeEnv) -> None:
    node = cut_over
    rendered = node.render_rollback()
    node.legacy_saved.unlink()
    assert node.run(rendered).returncode == 3


def test_rollback_refuses_when_config_exists_and_is_foreign(cut_over: NodeEnv) -> None:
    node = cut_over
    node.legacy.write_text("[server]\nport = 1\n")
    assert node.run(node.render_rollback()).returncode == 3


def test_rollback_is_idempotent(cut_over: NodeEnv) -> None:
    node = cut_over
    rendered = node.render_rollback()
    assert node.run(rendered).returncode == 0
    before = node.snapshot()
    calls = len(node.calls())
    again = node.run(rendered)
    assert again.returncode == 0
    assert "already rolled back" in again.stdout
    assert node.snapshot() == before
    assert len(node.calls()) == calls


def test_rollback_health_failure_puts_the_managed_layout_back(cut_over: NodeEnv) -> None:
    node = cut_over
    result = node.run(node.render_rollback(), env={"FAKE_CURL_FAIL": "1"})
    assert result.returncode == 4
    assert not node.legacy.exists()
    assert node.dropin.exists()
    assert node.etc_telemt.exists()
    assert node.restarts() == 2
    assert started_units(node) == []
    assert node.leftovers() == []


@pytest.mark.parametrize(
    "pattern",
    [
        "mv:-f -- * *telemt.toml",
        "mv:-f -- * *95-mtpanel-cutover.conf.rollback-bak",
        "systemctl:daemon-reload",
        "systemctl:restart telemt.service",
    ],
)
def test_rollback_fault_injection_restores_the_managed_layout(
    cut_over: NodeEnv, pattern: str
) -> None:
    node = cut_over
    result = node.run(node.render_rollback(), env={"FAKE_FAIL_ONCE": pattern})
    assert result.returncode == 1, result.stderr
    assert not node.legacy.exists()
    assert node.dropin.exists()
    assert node.etc_telemt.exists()
    assert node.leftovers() == []
    assert started_units(node) == []


def test_rollback_post_step_failures_are_exit_5(cut_over: NodeEnv) -> None:
    node = cut_over
    result = node.run(
        node.render_rollback(), env={"FAKE_FAIL": "systemctl:disable --now mtpanel-expire.timer"}
    )
    assert result.returncode == 5
    assert "COULD NOT DISABLE" in result.stderr
    assert node.legacy.exists()  # the node itself is rolled back
    result2 = node.run(
        node.render_rollback(), env={"FAKE_FAIL": "systemctl:enable --now legacy-panel.service"}
    )
    assert result2.returncode in (0, 5)


def test_rollback_check_and_not_root(cut_over: NodeEnv) -> None:
    node = cut_over
    rendered = node.render_rollback()
    before = node.snapshot()
    assert node.run(rendered, "--check").returncode == 0
    assert node.snapshot() == before
    assert node.run(rendered, env={"MTPANEL_CUTOVER_EUID": "5"}).returncode == 2
    assert node.run(rendered, "--bogus").returncode == 2


def test_rollback_self_delete(cut_over: NodeEnv) -> None:
    node = cut_over
    path = node.script_file(node.render_rollback(), "rb.sh")
    assert node.run(path, "--self-delete").returncode == 0
    assert not path.exists()


def test_rollback_without_start_units_warns_in_render(cut_over: NodeEnv) -> None:
    rendered = cut_over.render_rollback(start_units=())
    assert any("no --start-unit" in w for w in rendered.warnings)
    assert cut_over.run(rendered).returncode == 0
    assert started_units(cut_over) == []


def test_full_cycle_cutover_rollback_cutover(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0
    assert node.run(node.render_rollback()).returncode == 0
    # the rolled-back node is a legacy node again: its file is the merged one, which the panel
    # would have to re-import; a new cutover script for exactly that file works with NO manual
    # step (the rollback renamed the old .legacy copy, R07)
    merged = node.legacy.read_text()
    assert not node.legacy_saved.exists()
    again = node.run(node.render(merged))
    assert again.returncode == 0, again.stderr
    assert node.legacy_saved.read_text() == merged
    assert len(node.legacy_aside) == 1  # the first copy is kept next to the new one


def test_a_top_level_key_survives_cutover_and_rollback(node: NodeEnv) -> None:
    """control / node-b / node-a have a legacy `show_link = []` before their first table."""
    legacy = "# /etc/telemt.toml\nshow_link = []\n\n" + LEGACY
    node.write_legacy(legacy)
    assert node.run(node.render(legacy)).returncode == 0
    root = node.new_root.read_text()
    assert root.startswith('# /etc/telemt.toml\nshow_link = []\ninclude = "access/access.toml"\n')
    assert root.count("show_link") == 1
    assert load(node.access.read_text())["access"]["users"]
    assert "show_link" not in node.access.read_text()
    rolled = node.run(node.render_rollback(legacy))
    assert rolled.returncode == 0, rolled.stderr
    now = load(node.legacy.read_text())
    assert now["show_link"] == []
    (aside,) = node.legacy_aside
    assert aside.read_text() == legacy
