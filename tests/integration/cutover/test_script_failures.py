"""cutover-node.sh failure handling: preconditions, fault injection at every step, idempotence."""

from __future__ import annotations

import os
import subprocess

import pytest

from tests.integration.cutover.conftest import NodeEnv, assert_no_secrets
from tests.unit.test_cutover_support import API_AUTH, LEGACY, SECRET

NEW_PATHS = ("new_root", "access", "lock", "dropin", "expire_service", "expire_timer")


def assert_legacy_intact(node: NodeEnv) -> None:
    assert node.legacy.read_text() == LEGACY
    assert not node.legacy_saved.exists()
    for name in NEW_PATHS:
        assert not getattr(node, name).exists(), name
    assert node.leftovers() == []


def started(node: NodeEnv) -> list[str]:
    return [c for c in node.tool_calls("systemctl") if " start legacy-" in c]


# ---------------------------------------------------------------------------
# preconditions: nothing is changed
# ---------------------------------------------------------------------------


def test_sha_mismatch_exit_3_and_nothing_touched(node: NodeEnv) -> None:
    rendered = node.render()
    node.write_legacy(LEGACY + "# edited\n")
    before = node.snapshot()
    result = node.run(rendered)
    assert result.returncode == 3, result.stderr
    assert node.snapshot() == before
    assert node.tool_calls("systemctl") == [c for c in node.tool_calls("systemctl") if " cat " in c]
    assert node.restarts() == 0
    assert "expected sha256" in result.stderr
    assert_no_secrets(result.stdout, result.stderr)


def test_one_byte_difference_is_enough(node: NodeEnv) -> None:
    rendered = node.render()
    node.write_legacy(LEGACY.replace("normal", "norma1"))
    assert node.run(rendered).returncode == 3


def test_missing_legacy_config_exit_3(node: NodeEnv) -> None:
    rendered = node.render()
    node.legacy.unlink()
    result = node.run(rendered)
    assert result.returncode == 3
    assert "does not exist" in result.stderr


def test_not_root_exit_2(node: NodeEnv) -> None:
    result = node.run(node.render(), env={"MTPANEL_CUTOVER_EUID": "1000"})
    assert result.returncode == 2
    assert "root" in result.stderr
    assert_legacy_intact(node)


@pytest.mark.skipif(os.geteuid() == 0, reason="root passes the real check")
@pytest.mark.parametrize("which", ["cutover", "rollback"])
def test_a_pretended_uid_is_ignored_without_the_fake_root(node: NodeEnv, which: str) -> None:
    """The EUID seam works only inside a fake root prefix: an exported override cannot make a
    non-root user pass the production check."""
    rendered = node.render() if which == "cutover" else node.render_rollback()
    env = {k: v for k, v in node.base_env.items() if k != "MTPANEL_CUTOVER_ROOT"}
    script = node.script_file(rendered, "pretend.sh")
    result = subprocess.run(  # noqa: S603
        ["bash", str(script), "--check"],  # noqa: S607
        env={**env, "MTPANEL_CUTOVER_EUID": "0"},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 2
    assert "must run as root" in result.stderr
    assert node.calls() == []


def test_unknown_option_exit_2(node: NodeEnv) -> None:
    result = node.run(node.render(), "--frobnicate")
    assert result.returncode == 2
    assert "unknown option" in result.stderr


def test_symlinked_config_exit_2(node: NodeEnv) -> None:
    rendered = node.render()
    real = node.root / "elsewhere.toml"
    real.write_text(LEGACY)
    node.legacy.unlink()
    node.legacy.symlink_to(real)
    assert node.run(rendered).returncode == 2


def test_missing_binary_exit_2(node: NodeEnv) -> None:
    rendered = node.render()
    node.telemt_bin.unlink()
    result = node.run(rendered)
    assert result.returncode == 2
    assert "telemt binary" in result.stderr
    assert_legacy_intact(node)


def test_non_executable_binary_exit_2(node: NodeEnv) -> None:
    rendered = node.render()
    node.telemt_bin.chmod(0o644)
    assert node.run(rendered).returncode == 2


def test_missing_unit_exit_2(node: NodeEnv) -> None:
    result = node.run(node.render(), env={"FAKE_FAIL": "systemctl:cat *"})
    assert result.returncode == 2
    assert "does not exist" in result.stderr


def test_missing_tool_exit_2(node: NodeEnv) -> None:
    (node.bin / "visudo").unlink()
    result = node.run(node.render())
    assert result.returncode == 2
    assert "required commands" in result.stderr


def test_existing_different_legacy_copy_exit_2(node: NodeEnv) -> None:
    node.legacy_saved.write_text("something else")
    result = node.run(node.render())
    assert result.returncode == 2
    assert node.legacy.read_text() == LEGACY


def test_check_mode_changes_nothing(node: NodeEnv) -> None:
    rendered = node.render()
    before = node.snapshot()
    result = node.run(rendered, "--check")
    assert result.returncode == 0
    assert "check passed" in result.stdout
    assert node.snapshot() == before
    assert node.restarts() == 0
    assert node.tool_calls("useradd") == []


def test_help_exit_0(node: NodeEnv) -> None:
    result = node.run(node.render(), "--help")
    assert result.returncode == 0
    assert "Exit codes" in result.stdout


def test_install_packages_runs_apt_only_when_asked(node: NodeEnv) -> None:
    (node.bin / "visudo").unlink()
    (node.bin / "visudo-real").write_text("#!/bin/sh\nexit 0\n")
    result = node.run(node.render(install_packages=True))
    # apt-get is a fake that does not create visudo: the script re-checks and refuses
    assert result.returncode == 2
    assert node.tool_calls("apt-get") == ["apt-get install -y sudo python3-minimal curl"]


# ---------------------------------------------------------------------------
# health failure
# ---------------------------------------------------------------------------


def test_health_timeout_rolls_back_exact_bytes(node: NodeEnv) -> None:
    rendered = node.render()
    result = node.run(rendered, env={"FAKE_CURL_FAIL": "1"})
    assert result.returncode == 4, result.stderr
    assert node.legacy.read_bytes() == LEGACY.encode()
    assert_legacy_intact(node)
    # the cutover restart and ONE more to return to the old config
    assert node.restarts() == 2
    assert len(started(node)) == 2
    assert "ROLLING BACK" in result.stderr
    assert_no_secrets(result.stdout, result.stderr)


def test_health_that_comes_late_still_succeeds(node: NodeEnv) -> None:
    result = node.run(node.render(), env={"FAKE_CURL_FAIL_FIRST": "30"})
    assert result.returncode == 0, result.stderr
    assert node.restarts() == 1


def test_health_check_sends_the_key_on_stdin_not_in_arguments(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0
    assert all(API_AUTH not in c for c in node.calls())
    assert f"Authorization: {API_AUTH}" in (node.state / "curl.stdin").read_text()
    assert "127.0.0.1:9091/v1/health" in node.tool_calls("curl")[0]


# ---------------------------------------------------------------------------
# fault injection at every step
# ---------------------------------------------------------------------------

FAULTS = [
    ("stop-legacy", "systemctl:stop legacy-notify.timer", 1),
    ("useradd", "useradd:*", 1),
    ("usermod", "usermod:*", 1),
    ("getent", "getent:*", 1),
    ("visudo", "visudo:*", 1),
    ("runuser", "runuser:*", 1),
    ("mktemp-root", "mktemp:*telemt.toml.*", 1),
    ("mktemp-access", "mktemp:*access.toml.*", 1),
    ("mv-root-conf", "mv:-f -- * *telemt/telemt.toml", 1),
    ("mv-access-conf", "mv:-f -- * *access/access.toml", 1),
    ("mv-dropin", "mv:-f -- * *95-mtpanel-cutover.conf", 1),
    ("mv-timer-unit", "mv:-f -- * *mtpanel-expire.timer", 1),
    ("chown-layout", "chown:root:telemt *", 1),
    ("touch-lock", "touch:*telemt.toml.lock", 1),
    ("daemon-reload", "systemctl:daemon-reload", 1),
    ("enable-timer", "systemctl:enable mtpanel-expire.timer", 1),
    ("restart", "systemctl:restart telemt.service", 1),
    ("start-timer", "systemctl:start mtpanel-expire.timer", 1),
    ("move-legacy", "mv:-f -- * *telemt.toml.legacy", 1),
]


@pytest.mark.parametrize(("name", "pattern", "code"), FAULTS, ids=[f[0] for f in FAULTS])
def test_fault_at_every_step_restores_the_legacy_state(
    node: NodeEnv, name: str, pattern: str, code: int
) -> None:
    # one-time failure: the rollback's own use of the same command must work
    result = node.run(node.render(), env={"FAKE_FAIL_ONCE": pattern})
    assert result.returncode == code, (name, result.stderr)
    assert node.legacy.read_bytes() == LEGACY.encode()
    assert not node.legacy_saved.exists()
    for attr in NEW_PATHS:
        assert not getattr(node, attr).exists(), (name, attr)
    assert node.leftovers() == [], name
    # the legacy units this run stopped are started again, whichever step failed
    assert len(started(node)) == 2, (name, node.calls())
    assert node.restarts() <= 2
    assert_no_secrets(result.stdout, result.stderr)


def test_failed_restart_is_restarted_once_more_on_rollback(node: NodeEnv) -> None:
    result = node.run(node.render(), env={"FAKE_FAIL_ONCE": "systemctl:restart telemt.service"})
    assert result.returncode == 1
    assert node.restarts() == 2
    assert_legacy_intact(node)


def test_rollback_failure_is_exit_5_with_instructions(node: NodeEnv) -> None:
    result = node.run(
        node.render(),
        env={"FAKE_CURL_FAIL": "1", "FAKE_FAIL": "systemctl:restart telemt.service\nrm:-f -- *"},
    )
    assert result.returncode == 5
    assert "COULD NOT" in result.stderr or "ROLLING BACK" in result.stderr


def test_legacy_unit_that_cannot_be_started_is_exit_5(node: NodeEnv) -> None:
    result = node.run(
        node.render(),
        env={"FAKE_CURL_FAIL": "1", "FAKE_FAIL": "systemctl:start legacy-panel.service"},
    )
    assert result.returncode == 5
    assert "COULD NOT START legacy-panel.service" in result.stderr


def test_legacy_units_are_not_started_on_success(node: NodeEnv) -> None:
    result = node.run(node.render())
    assert result.returncode == 0
    assert started(node) == []
    assert "stay stopped" in result.stdout
    assert [c for c in node.tool_calls("systemctl") if c.startswith("systemctl stop legacy")] == [
        "systemctl stop legacy-panel.service",
        "systemctl stop legacy-notify.timer",
    ]


def test_inactive_legacy_units_are_left_alone(node: NodeEnv) -> None:
    result = node.run(node.render(), env={"FAKE_ACTIVE": ""})
    assert result.returncode == 0
    assert [c for c in node.tool_calls("systemctl") if " stop " in c] == []
    assert "not active: left alone" in result.stdout


def test_start_order_is_the_start_list_not_the_stop_list(node: NodeEnv) -> None:
    node.run(node.render(), env={"FAKE_CURL_FAIL": "1"})
    assert started(node) == [
        "systemctl start legacy-notify.timer",
        "systemctl start legacy-panel.service",
    ]


def test_secret_not_in_failure_output(node: NodeEnv) -> None:
    result = node.run(node.render(), env={"FAKE_CURL_FAIL": "1"})
    assert SECRET not in result.stdout + result.stderr
