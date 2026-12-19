"""The generated cutover-node.sh against a fake node: the happy path."""

from __future__ import annotations

import hashlib
import stat

from tests.integration.cutover.conftest import HELPER_TEXT, NodeEnv, assert_no_secrets
from tests.unit.test_cutover_support import API_AUTH, HUB, LEGACY, SECRET, SSH_KEY, load


def test_cutover_happy_path(node: NodeEnv) -> None:
    rendered = node.render()
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr + result.stdout
    assert node.restarts() == 1
    assert node.new_root.exists()
    assert node.access.exists()
    assert node.legacy_saved.read_text() == LEGACY
    assert not node.legacy.exists()
    assert node.helper.read_bytes() == HELPER_TEXT
    assert_no_secrets(result.stdout, result.stderr)


def test_files_match_the_render(node: NodeEnv) -> None:
    rendered = node.render()
    assert node.run(rendered).returncode == 0
    assert hashlib.sha256(node.new_root.read_bytes()).hexdigest() == rendered.root_sha256
    assert hashlib.sha256(node.access.read_bytes()).hexdigest() == rendered.access_sha256
    assert hashlib.sha256(node.legacy_saved.read_bytes()).hexdigest() == rendered.old_sha256
    assert load(node.new_root.read_text())["server"]["api"]["auth_header"] == API_AUTH
    assert SECRET in node.access.read_text()
    assert node.new_root.read_text().startswith('include = "access/access.toml"\n')
    assert node.sudoers.exists()
    assert SSH_KEY.split()[1] in node.authorized_keys.read_text()
    assert f'from="{HUB}"' in node.authorized_keys.read_text()
    assert node.expire_service.exists()
    assert node.expire_timer.exists()


def test_modes(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0

    def mode(p: object) -> int:
        return stat.S_IMODE(p.stat().st_mode)  # type: ignore[attr-defined]

    assert mode(node.new_root) == 0o640
    assert mode(node.access) == 0o600
    assert mode(node.lock) == 0o600
    assert mode(node.etc_telemt) == 0o750
    assert mode(node.access.parent) == 0o700
    assert mode(node.root / "var/lib/telemt") == 0o700
    assert mode(node.helper) == 0o755
    assert mode(node.sudoers) == 0o440
    assert mode(node.authorized_keys) == 0o644
    assert mode(node.authorized_keys.parent) == 0o755


def test_exactly_one_telemt_restart_and_the_order_of_steps(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0
    assert node.restarts() == 1
    calls = node.calls()
    restart = calls.index("systemctl restart telemt.service")
    # the new layout and the drop-in are on disk when telemt restarts; the old file still is
    assert "at-restart dropin present" in calls
    assert any(c.startswith("at-restart legacy-config present sha") for c in calls)
    assert any(c.startswith("at-restart new-root sha") for c in calls)
    reload_ = calls.index("systemctl daemon-reload")
    assert reload_ < restart
    assert calls.index("systemctl enable mtpanel-expire.timer") < restart
    # health -> timer -> (move happens in the script, not logged) ; timer starts after restart
    assert calls.index("systemctl start mtpanel-expire.timer") > restart
    assert [c for c in calls if c.startswith("curl ")]


def test_dropin_text(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0
    text = node.dropin.read_text()
    assert "User=telemt\n" in text
    assert "\nExecStart=\nExecStart=/usr/local/bin/telemt /etc/telemt/telemt.toml\n" in text
    assert "AmbientCapabilities=CAP_NET_BIND_SERVICE" in text
    assert "WorkingDirectory=/var/lib/telemt" in text
    assert "Environment=RUST_LOG=info,telemt::links=off" in text
    assert "ReadWritePaths=/etc/telemt/access /etc/telemt/telemt.toml.lock /var/lib/telemt" in text


def test_extra_read_write_paths(node: NodeEnv) -> None:
    assert node.run(node.render(read_write_paths=["/srv/tls-cache"])).returncode == 0
    assert "/var/lib/telemt /srv/tls-cache" in node.dropin.read_text()


def test_users_helper_and_ssh_setup_calls(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0
    adds = node.tool_calls("useradd")
    assert len(adds) == 2
    assert any("--system" in c and c.endswith(" telemt") for c in adds)
    assert any("--shell /bin/sh" in c and c.endswith(" mtpanel") for c in adds)
    assert "usermod -p * mtpanel" in node.calls()
    assert any(c.startswith("visudo -cf ") for c in node.calls())
    sudoers = node.sudoers.read_text()
    assert "mtpanel ALL=(root) NOPASSWD: /usr/local/sbin/mtpanel-node --ssh" in sudoers
    keys = node.authorized_keys.read_text()
    assert keys.startswith(
        'restrict,from="10.66.0.1",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" '
        "ssh-ed25519 "
    )
    chowns = node.tool_calls("chown")
    assert any(c.startswith("chown root:telemt ") and c.endswith("/etc/telemt") for c in chowns)
    assert any(
        c.startswith("chown telemt:telemt ") and c.endswith("telemt.toml.lock") for c in chowns
    )
    assert any(c.startswith("chown telemt:telemt ") and "/access" in c for c in chowns)


def test_existing_users_are_not_created_again(node: NodeEnv) -> None:
    result = node.run(node.render(), env={"FAKE_USERS": "telemt mtpanel"})
    assert result.returncode == 0
    assert node.tool_calls("useradd") == []


def test_journald_and_timesyncd_soft_steps(node: NodeEnv) -> None:
    assert node.run(node.render()).returncode == 0
    assert "systemctl enable --now systemd-timesyncd.service" in node.calls()
    assert "SystemMaxUse=1G" in (node.root / "etc/systemd/journald.conf.d/mtpanel.conf").read_text()
    assert "systemctl restart systemd-journald.service" in node.calls()


def test_soft_step_failures_only_warn(node: NodeEnv) -> None:
    result = node.run(
        node.render(),
        env={
            "FAKE_FAIL": "systemctl:enable --now systemd-timesyncd.service\n"
            "systemctl:restart systemd-journald.service"
        },
    )
    assert result.returncode == 0
    assert "WARNING" in result.stderr
    assert node.legacy_saved.exists()


def test_lock_file_content_is_kept_when_it_exists(node: NodeEnv) -> None:
    node.etc_telemt.mkdir()
    node.lock.write_text("keep")
    assert node.run(node.render()).returncode == 0
    assert node.lock.read_text() == "keep"


def test_idempotent_rerun_changes_nothing(node: NodeEnv) -> None:
    rendered = node.render()
    assert node.run(rendered).returncode == 0
    before = node.snapshot()
    calls = len(node.calls())
    again = node.run(rendered)
    assert again.returncode == 0
    assert "already cut over" in again.stdout
    assert node.snapshot() == before
    assert len(node.calls()) == calls
    assert node.restarts() == 1


def test_rerun_after_panel_changed_the_root_file_only_warns(node: NodeEnv) -> None:
    rendered = node.render()
    assert node.run(rendered).returncode == 0
    node.new_root.write_text(node.new_root.read_text() + "\n# panel edit\n")
    again = node.run(rendered)
    assert again.returncode == 0
    assert "differs" in again.stderr


def test_access_toml_written_by_the_api_is_not_touched_on_rerun(node: NodeEnv) -> None:
    rendered = node.render()
    assert node.run(rendered).returncode == 0
    node.access.write_text('[access.users]\nnew = "x"\n')
    assert node.run(rendered).returncode == 0
    assert node.access.read_text() == '[access.users]\nnew = "x"\n'


def test_rerun_after_a_rolled_back_attempt_succeeds(node: NodeEnv) -> None:
    rendered = node.render()
    assert node.run(rendered, env={"FAKE_CURL_FAIL": "1"}).returncode == 4
    again = node.run(rendered)
    assert again.returncode == 0, again.stderr
    assert node.legacy_saved.read_text() == LEGACY


def test_rerun_over_a_partial_new_layout_replaces_it(node: NodeEnv) -> None:
    node.etc_telemt.mkdir()
    node.new_root.write_text("stale")
    (node.etc_telemt / "access").mkdir()
    node.access.write_text("stale")
    rendered = node.render()
    assert node.run(rendered).returncode == 0
    assert hashlib.sha256(node.new_root.read_bytes()).hexdigest() == rendered.root_sha256
    assert node.leftovers() == []


def test_failed_rerun_over_a_partial_layout_restores_it(node: NodeEnv) -> None:
    node.etc_telemt.mkdir()
    node.new_root.write_text("stale")
    result = node.run(node.render(), env={"FAKE_CURL_FAIL": "1"})
    assert result.returncode == 4
    assert node.new_root.read_text() == "stale"
    assert node.leftovers() == []


def test_thousand_users(node: NodeEnv) -> None:
    rows = "".join(f'user{i:04d} = "{i:032x}"\n' for i in range(1000))
    text = LEGACY.replace("[access.users]\n", "[access.users]\n" + rows)
    node.write_legacy(text)
    rendered = node.render(text)
    assert rendered.users == 1002
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr
    assert len(load(node.access.read_text())["access"]["users"]) == 1002
    assert_no_secrets(result.stdout, result.stderr)


def test_legacy_config_path_with_a_space(node: NodeEnv) -> None:
    directory = node.root / "opt" / "my telemt"
    directory.mkdir(parents=True)
    (directory / "telemt.toml").write_text(LEGACY)
    rendered = node.render(config_path="/opt/my telemt/telemt.toml")
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr
    assert (directory / "telemt.toml.legacy").read_text() == LEGACY
    assert node.legacy.exists()  # the other legacy file of the fixture is untouched


def test_self_delete(node: NodeEnv) -> None:
    path = node.script_file(node.render(), "script.sh")
    assert node.run(path, "--self-delete").returncode == 0
    assert not path.exists()


def test_self_delete_keeps_the_script_on_failure(node: NodeEnv) -> None:
    path = node.script_file(node.render(), "script.sh")
    assert node.run(path, "--self-delete", env={"FAKE_CURL_FAIL": "1"}).returncode == 4
    assert path.exists()


def test_stdout_has_no_secrets_and_script_is_0600(node: NodeEnv) -> None:
    path = node.script_file(node.render(), "script.sh")
    result = node.run(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert_no_secrets(result.stdout, result.stderr)
    assert "ee" + SECRET not in result.stdout


def test_truncated_script_does_not_change_the_node(node: NodeEnv) -> None:
    text = node.render().text
    cut = text[: text.index("MTPANEL_ACCESS_END") - 40] + "\nMTPANEL_ACCESS_END\n"
    path = node.root / "cut.sh"
    path.write_text(cut)
    result = node.run(path)
    assert result.returncode != 0
    assert node.legacy.read_text() == LEGACY
    assert not node.new_root.exists() or not node.legacy_saved.exists()
