"""The generated script, run for real: the happy path and the idempotent cases."""

# ruff: noqa: S607

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path

import pytest

from mtpanel.shadow.script import DROPIN_TEXT, render_nft_conf
from tests.integration.shadow.conftest import NodeEnv, assert_no_secrets
from tests.unit.test_shadow_support import HUB, LEGACY, LEGACY_PATCHED, MIRROR, patch


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def order(calls: list[str], *needles: str) -> list[int]:
    """Index of the first call that starts with each needle (asserting each exists)."""
    out = []
    for needle in needles:
        idx = next((i for i, c in enumerate(calls) if c.startswith(needle)), None)
        assert idx is not None, f"{needle!r} not in {calls}"
        out.append(idx)
    return out


def test_happy_path_writes_the_patched_config(node: NodeEnv) -> None:
    rendered = node.render()
    r = node.run(rendered)
    assert r.returncode == 0, r.stderr
    expected = patch(LEGACY, (MIRROR,)).new_text
    assert node.config.read_bytes() == expected.encode()
    assert sha(node.config.read_bytes()) == rendered.new_sha256
    assert_no_secrets(r.stdout, r.stderr)
    assert node.leftovers() == []


def test_backup_is_the_original_with_mode_0600(node: NodeEnv) -> None:
    node.run(node.render())
    (backup,) = node.backups()
    assert backup.read_bytes() == LEGACY.encode()
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert backup.name.startswith("telemt.toml.shadow-bak.20")


def test_mode_and_owner_of_the_config_are_preserved(node: NodeEnv) -> None:
    node.config.chmod(0o640)
    if os.geteuid() == 0:
        os.chown(node.config, 1234, 5678)
    before = node.config.stat()
    assert node.run(node.render()).returncode == 0
    after = node.config.stat()
    assert stat.S_IMODE(after.st_mode) == 0o640
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert node.config.stat().st_ino != before.st_ino  # replaced atomically, not edited in place


def test_unusual_mode_is_preserved(node: NodeEnv) -> None:
    node.config.chmod(0o444)
    assert node.run(node.render()).returncode == 0
    assert stat.S_IMODE(node.config.stat().st_mode) == 0o444


def test_dropin_nft_files_and_unit_content(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0
    assert node.dropin.read_text() == DROPIN_TEXT
    assert "RUST_LOG=info,telemt::links=off" in node.dropin.read_text()
    conf = node.nft_conf.read_text()
    assert conf.rstrip("\n") == render_nft_conf(
        hub_awg_ip=HUB, api_port=9091, mirror_cidrs=[f"{MIRROR}/32"], mirror_port=8443
    )
    assert stat.S_IMODE(node.nft_conf.stat().st_mode) == 0o600
    unit = node.nft_unit.read_text()
    assert "Before=telemt.service" in unit
    assert "Type=oneshot" in unit
    assert "ExecStart=/usr/sbin/nft -f /etc/mtpanel-node/nft.conf" in unit
    assert "WantedBy=multi-user.target" in unit
    assert (node.state / "nft.loaded").read_text() == conf


def test_nft_conf_only_touches_the_api_and_mirror_ports(node: NodeEnv) -> None:
    node.run(node.render())
    conf = node.nft_conf.read_text()
    assert "table inet mtpanel {}\nflush table inet mtpanel\n" in conf
    assert "dport 22" not in conf
    assert conf.count("dport 9091") == 2
    assert f"dport 8443 ip saddr != {{ {MIRROR} }} drop" in conf
    assert "nftables.conf" not in conf


def test_exactly_one_telemt_restart_in_the_right_order(node: NodeEnv) -> None:
    node.run(node.render())
    calls = node.tool_calls("systemctl")
    restarts = [c for c in calls if c.startswith("systemctl restart")]
    assert restarts == ["systemctl restart telemt.service"]
    idx = order(
        calls,
        "systemctl stop legacy-panel.service",
        "systemctl stop legacy-notify.timer",
        "systemctl daemon-reload",
        "systemctl enable mtpanel-nft.service",
        "systemctl restart",
        "systemctl start legacy-notify.timer",
        "systemctl start legacy-panel.service",
    )
    assert idx == sorted(idx)


def test_everything_is_in_place_when_telemt_restarts(node: NodeEnv) -> None:
    node.run(node.render())
    calls = node.calls()
    assert f"at-restart config-sha {sha(node.config.read_bytes())}" in calls
    assert sha(node.config.read_bytes()) == sha(patch(LEGACY, (MIRROR,)).new_text.encode())
    assert "at-restart dropin present" in calls
    assert "at-restart nft loaded" in calls


def test_nft_is_checked_then_loaded_before_the_restart(node: NodeEnv) -> None:
    node.run(node.render())
    calls = node.calls()
    idx = order(calls, "nft -c -f", "nft -f", "systemctl restart", "curl")
    assert idx == sorted(idx)


def test_health_is_polled_on_loopback_after_the_restart(node: NodeEnv) -> None:
    node.run(node.render())
    (curl,) = node.tool_calls("curl")
    assert curl.endswith("http://127.0.0.1:9091/v1/health")
    assert "-f" in curl.split()[1]  # an HTTP error status counts as failure


def test_health_url_follows_the_api_port(node: NodeEnv) -> None:
    node.write_config(LEGACY.replace("9091", "19091"))
    rendered = node.render(LEGACY.replace("9091", "19091"), api_port=19091)
    assert node.run(rendered).returncode == 0
    assert node.tool_calls("curl")[0].endswith(":19091/v1/health")
    assert "dport 19091" in node.nft_conf.read_text()


def test_late_api_is_waited_for(node: NodeEnv) -> None:
    r = node.run(node.render(), env={"FAKE_CURL_FAIL_FIRST": "7"})
    assert r.returncode == 0
    assert len(node.tool_calls("curl")) == 8
    assert node.tool_calls("sleep") == ["sleep 1"] * 7


def test_inactive_legacy_units_are_left_alone(node: NodeEnv) -> None:
    r = node.run(node.render(), env={"FAKE_ACTIVE": "legacy-panel.service"})
    assert r.returncode == 0
    calls = node.tool_calls("systemctl")
    assert "systemctl stop legacy-panel.service" in calls
    assert "systemctl start legacy-panel.service" in calls
    assert not any(
        "legacy-notify.timer" in c and not c.startswith("systemctl is-active") for c in calls
    )
    assert "legacy-notify.timer is not active" in r.stdout


def test_no_legacy_units_at_all(node: NodeEnv) -> None:
    rendered = node.render(stop_units=(), start_units=())
    assert node.run(rendered).returncode == 0
    assert not [c for c in node.tool_calls("systemctl") if c.split()[1] in {"stop", "start"}]


def test_start_order_follows_the_start_list(node: NodeEnv) -> None:
    rendered = node.render(
        stop_units=("a.timer", "b.service", "c.timer"),
        start_units=("b.service", "c.timer", "a.timer"),
    )
    node.run(rendered, env={"FAKE_ACTIVE": "a.timer b.service c.timer"})
    starts = [
        c.split()[-1] for c in node.tool_calls("systemctl") if c.startswith("systemctl start")
    ]
    assert starts == ["b.service", "c.timer", "a.timer"]
    stops = [c.split()[-1] for c in node.tool_calls("systemctl") if c.startswith("systemctl stop")]
    assert stops == ["a.timer", "b.service", "c.timer"]


def test_journal_is_untouched_by_default(node: NodeEnv) -> None:
    node.run(node.render())
    assert node.tool_calls("journalctl") == []


def test_journal_vacuum_runs_only_with_the_flag_and_after_the_restart(node: NodeEnv) -> None:
    r = node.run(node.render(vacuum_journal=True))
    assert r.returncode == 0
    assert node.tool_calls("journalctl") == [
        "journalctl --rotate",
        "journalctl --vacuum-time=1s",
    ]
    assert "deletes ALL journal history" in r.stderr
    calls = node.calls()
    assert order(calls, "curl", "journalctl --rotate") == sorted(
        order(calls, "curl", "journalctl --rotate")
    )


def test_journal_vacuum_failure_is_only_a_warning(node: NodeEnv) -> None:
    r = node.run(node.render(vacuum_journal=True), env={"FAKE_FAIL": "journalctl:--rotate*"})
    assert r.returncode == 0
    assert "vacuum failed" in r.stderr
    assert node.config.read_bytes() == patch(LEGACY, (MIRROR,)).new_text.encode()


def test_summary_has_the_hashes_and_the_hand_rollback(node: NodeEnv) -> None:
    rendered = node.render()
    r = node.run(rendered)
    assert rendered.old_sha256 in r.stdout
    assert rendered.new_sha256 in r.stdout
    assert "curl http://<node AWG IP>:9091/v1/health" in r.stdout
    assert "Roll back by hand" in r.stdout
    assert "telemt.toml.shadow-bak." in r.stdout


def test_check_mode_changes_nothing_and_calls_nothing(node: NodeEnv) -> None:
    before = node.config.read_bytes()
    r = node.run(node.render(), "--check")
    assert r.returncode == 0
    assert "check passed" in r.stdout
    assert node.config.read_bytes() == before
    assert node.calls() == []
    assert node.backups() == []
    assert not node.dropin.exists()


def test_help_prints_usage_and_exit_codes(node: NodeEnv) -> None:
    r = node.run(node.render(), "--help")
    assert r.returncode == 0
    assert "--self-delete" in r.stdout
    assert "Exit codes" in r.stdout
    assert node.calls() == []


def test_self_delete_removes_the_script_after_success(node: NodeEnv) -> None:
    script = node.script_file(node.render())
    r = node.run(script, "--self-delete")
    assert r.returncode == 0
    assert not script.exists()
    assert "removed itself" in r.stdout


def test_script_is_kept_without_the_flag(node: NodeEnv) -> None:
    script = node.script_file(node.render())
    assert node.run(script).returncode == 0
    assert script.exists()


def test_self_delete_does_not_happen_on_failure(node: NodeEnv) -> None:
    script = node.script_file(node.render())
    r = node.run(script, "--self-delete", env={"FAKE_CURL_FAIL": "1"})
    assert r.returncode == 4
    assert script.exists()


def test_self_delete_does_not_happen_on_a_refusal(node: NodeEnv) -> None:
    script = node.script_file(node.render())
    node.write_config(LEGACY + "# changed\n")
    r = node.run(script, "--self-delete")
    assert r.returncode == 3
    assert script.exists()


def test_script_survives_being_piped_into_bash(node: NodeEnv) -> None:
    rendered = node.render()
    full = {**node.base_env}
    r = subprocess.run(
        ["bash", "-s", "--", "--self-delete"],
        input=rendered.text,
        env=full,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    assert sha(node.config.read_bytes()) == rendered.new_sha256


def test_second_run_is_already_in_shadow_mode(node: NodeEnv) -> None:
    rendered = node.render()
    assert node.run(rendered).returncode == 0
    node.log.write_text("")
    r = node.run(rendered)
    assert r.returncode == 0
    assert "already in shadow mode" in r.stdout
    assert node.calls() == []  # nothing stopped, nothing restarted
    assert len(node.backups()) == 1


def test_already_patched_config_is_detected(node: NodeEnv) -> None:
    rendered = node.render()
    node.write_config(patch(LEGACY, (MIRROR,)).new_text, mode=0o640)
    before = node.config.stat().st_mtime_ns
    r = node.run(rendered)
    assert r.returncode == 0
    assert "already in shadow mode" in r.stdout
    assert node.calls() == []
    assert node.config.stat().st_mtime_ns == before
    assert node.backups() == []
    assert "drop-in" in r.stderr  # a missing drop-in is reported, not created


def test_a_hand_patched_file_renders_a_noop_script_with_a_warning(node: NodeEnv) -> None:
    rendered = node.render(LEGACY_PATCHED, mirror_source_ips=())
    assert rendered.old_sha256 == rendered.new_sha256
    assert any("already holds every shadow setting" in w for w in rendered.warnings)


def test_paths_may_contain_spaces_quotes_and_dollars(node: NodeEnv) -> None:
    nasty = '/etc/te lemt\'s $(touch PWNED) `touch PWNED2` "x".toml'
    target = Path(str(node.root) + nasty)
    target.write_bytes(LEGACY.encode())
    target.chmod(0o640)
    rendered = node.render(config_path=nasty)
    env = {"FAKE_CONFIG": str(target)}
    r = node.run(rendered, env=env)
    assert r.returncode == 0, r.stderr
    assert target.read_bytes() == patch(LEGACY, (MIRROR,)).new_text.encode()
    assert not list(node.root.rglob("PWNED*"))
    assert not list(Path.cwd().glob("PWNED*"))
    assert len(list(target.parent.glob(f"{target.name}.shadow-bak.*"))) == 1


@pytest.mark.parametrize(
    "name",
    ["node a", "n'ode", 'n"ode', "n$(touch PWNED)ode", "n`touch PWNED`", "n;rm -rf x", "нода"],
)
def test_hostile_node_names_are_inert(node: NodeEnv, name: str) -> None:
    rendered = node.render(node_name=name)
    r = node.run(rendered)
    assert r.returncode == 0, r.stderr
    assert not list(node.root.rglob("PWNED*"))
    assert name in r.stdout


def test_node_name_newline_cannot_break_out_of_the_header_comment(node: NodeEnv) -> None:
    rendered = node.render(node_name="x\ntouch PWNED\n#")
    head = rendered.text.split("set -euo pipefail")[0]
    assert "\ntouch PWNED" not in head
    r = node.run(rendered)
    assert r.returncode == 0
    assert not list(node.root.rglob("PWNED*"))


def test_created_directories_are_0755(node: NodeEnv) -> None:
    node.run(node.render())
    assert stat.S_IMODE(node.nft_conf.parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(node.dropin.parent.stat().st_mode) == 0o755
