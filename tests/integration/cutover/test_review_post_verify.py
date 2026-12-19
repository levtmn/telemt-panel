"""Review: a failure AFTER the cutover is complete must never start the legacy units again."""

from __future__ import annotations

from pathlib import Path

from tests.integration.cutover.conftest import NodeEnv
from tests.unit.test_cutover_support import LEGACY


def started(node: NodeEnv) -> list[str]:
    return [c for c in node.tool_calls("systemctl") if " start legacy-" in c]


def test_cleanup_rm_failure_after_verified_is_only_a_warning(node: NodeEnv) -> None:
    node.etc_telemt.mkdir()
    node.new_root.write_text("stale")  # becomes a REPLACED file: the final cleanup rm runs
    result = node.run(node.render(), env={"FAKE_FAIL": "rm:-f -- *cutover-prev"})
    assert result.returncode == 0, result.stderr
    assert "could not remove" in result.stderr
    assert node.legacy_saved.read_text() == LEGACY
    assert started(node) == []


def test_signal_after_verified_keeps_legacy_units_stopped(node: NodeEnv, tmp_path: Path) -> None:
    """SIGTERM during the soft steps (ssh dropped): done is done, the old panel stays off."""
    wrapper = tmp_path / "systemctl-term"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        'case "$*" in "enable --now systemd-timesyncd.service") kill -TERM $PPID; '
        "/bin/sleep 1 ;; esac\n"
        f'exec "{node.bin}/systemctl" "$@"\n'
    )
    wrapper.chmod(0o755)
    result = node.run(node.render(), env={"MTPANEL_SYSTEMCTL": str(wrapper)})
    assert result.returncode == 5, (result.stdout, result.stderr)
    assert node.legacy_saved.read_text() == LEGACY
    assert not node.legacy.exists()
    assert node.new_root.exists()
    assert node.dropin.exists()
    assert started(node) == []
    assert node.restarts() == 1
    assert "COMPLETE" in result.stderr


def test_rollback_signal_after_healthy_is_exit_5_and_keeps_the_old_config(
    node: NodeEnv, tmp_path: Path
) -> None:
    assert node.run(node.render()).returncode == 0
    node.log.write_text("")
    wrapper = tmp_path / "systemctl-term"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        'case "$*" in "disable --now mtpanel-expire.timer") kill -TERM $PPID; '
        "/bin/sleep 1 ;; esac\n"
        f'exec "{node.bin}/systemctl" "$@"\n'
    )
    wrapper.chmod(0o755)
    rendered = node.render_rollback()
    result = node.run(rendered, env={"MTPANEL_SYSTEMCTL": str(wrapper)})
    assert result.returncode == 5, (result.stdout, result.stderr)
    assert node.legacy.exists()  # NOT rolled back: telemt is already healthy on the old config
    assert not node.dropin.exists()
    assert node.restarts() == 1
    assert "finish by hand" in result.stderr
