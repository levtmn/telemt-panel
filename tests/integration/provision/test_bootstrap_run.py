"""The generated bootstrap script, executed for real against a fake node (design 10.1, 10.4)."""

# ruff: noqa: E501, PT018, C416

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.unit.test_provision_support import HELPER_TEXT, HUB, SSH_KEY, make_key

from .conftest import (
    FINGERPRINT,
    HOST_KEY_BLOB,
    NodeEnv,
    assert_no_secrets,
    make_node,
)

KEY_LINE = f'restrict,from="{HUB}",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" {SSH_KEY}'

LAYOUT = {
    "etc/telemt": "750 root:telemt",
    "etc/telemt/access": "700 telemt:telemt",
    "var/lib/telemt": "700 telemt:telemt",
    "etc/mtpanel-node": "700 root:root",
    "opt/telemt": "755 root:root",
    "opt/telemt/versions": "755 root:root",
    "etc/telemt/telemt.toml.lock": "600 telemt:telemt",
    "home/mtpanel": "755 root:root",
    "home/mtpanel/.ssh": "755 root:root",
    "home/mtpanel/.ssh/authorized_keys": "644 root:root",
    "usr/local/sbin/mtpanel-node": "755 root:root",
    "etc/sudoers.d/mtpanel": "440 root:root",
    "etc/systemd/journald.conf.d/mtpanel.conf": "644 root:root",
}


def run_ok(node: NodeEnv, *args: str) -> str:
    res = node.run(node.bootstrap(), *args)
    assert res.returncode == 0, res.stderr
    return res.stdout


# ---------------------------------------------------------------------------
# a clean host
# ---------------------------------------------------------------------------


def test_clean_host_gets_the_whole_layout(node: NodeEnv) -> None:
    out = run_ok(node)
    for rel, expected in LAYOUT.items():
        assert node.meta(node.p(rel)) == expected, rel
    assert node.helper.read_bytes() == HELPER_TEXT
    assert node.authorized_keys.read_text() == KEY_LINE + "\n"
    assert node.sudoers.read_text().splitlines()[1:] == [
        'Defaults!/usr/local/sbin/mtpanel-node env_keep += "SSH_ORIGINAL_COMMAND"',
        "mtpanel ALL=(root) NOPASSWD: /usr/local/sbin/mtpanel-node --ssh",
    ]
    assert (node.p("etc/systemd/journald.conf.d/mtpanel.conf")).read_text() == (
        "[Journal]\nSystemMaxUse=1G\nMaxRetentionSec=1month\n"
    )
    assert (node.p("etc/telemt/telemt.toml.lock")).read_bytes() == b""
    assert "changed (" in out
    assert node.leftovers() == []


def test_users_are_created_without_login_for_telemt(node: NodeEnv) -> None:
    run_ok(node)
    calls = node.tool_calls("useradd")
    assert (
        "useradd --system --user-group --home-dir /var/lib/telemt --no-create-home "
        "--shell /usr/sbin/nologin telemt"
    ) in calls
    assert (
        "useradd --system --user-group --home-dir /home/mtpanel --no-create-home "
        "--shell /bin/sh mtpanel"
    ) in calls
    # the mtpanel account is unlocked for key logins, exactly once
    assert node.tool_calls("usermod") == ["usermod -p * mtpanel"]


def test_existing_users_are_not_recreated(node: NodeEnv) -> None:
    node.extra_env["FAKE_USERS"] = "telemt mtpanel"
    node.extra_env["FAKE_UNLOCKED"] = "1"
    run_ok(node)
    assert node.tool_calls("useradd") == []
    assert node.tool_calls("usermod") == []


def test_a_locked_existing_mtpanel_account_is_unlocked(node: NodeEnv) -> None:
    node.extra_env["FAKE_USERS"] = "telemt mtpanel"
    out = run_ok(node)
    assert node.tool_calls("usermod") == ["usermod -p * mtpanel"]
    assert "unlocked the mtpanel account" in out


def test_home_of_the_account_comes_from_the_passwd_database(node: NodeEnv) -> None:
    node.extra_env["FAKE_USERS"] = "telemt mtpanel"
    node.extra_env["FAKE_MTPANEL_HOME"] = "/srv/mtp"
    run_ok(node)
    assert (node.p("srv/mtp/.ssh/authorized_keys")).read_text() == KEY_LINE + "\n"
    assert not node.p("home/mtpanel").exists()


@pytest.mark.parametrize("home", ["relative/path", "/", "/home/has space", "/x\ty"])
def test_a_strange_home_directory_is_refused(node: NodeEnv, home: str) -> None:
    node.extra_env["FAKE_USERS"] = "telemt mtpanel"
    node.extra_env["FAKE_MTPANEL_HOME"] = home
    res = node.run(node.bootstrap())
    assert res.returncode != 0
    assert node.helper.exists() is False


def test_visudo_checks_a_temp_file_before_the_rename(node: NodeEnv) -> None:
    run_ok(node)
    checks = [c for c in node.tool_calls("visudo")]
    assert len(checks) == 1
    checked = checks[0].split(" ", 2)[2]
    assert checked.startswith(
        str(node.sudoers) + "."
    )  # next to the final file, never the final path
    assert checked != str(node.sudoers)
    # what visudo saw is what was installed
    assert (node.state / "visudo-checked").read_bytes() == node.sudoers.read_bytes()
    assert not Path(checked).exists()  # the temp file is gone after the rename


def test_the_temp_name_is_ignored_by_sudo(node: NodeEnv) -> None:
    # sudo skips files whose name contains a dot: the unchecked temp file is never read
    run_ok(node)
    checked = node.tool_calls("visudo")[0].split(" ", 2)[2]
    assert "." in Path(checked).name


def test_output_prints_host_key_fingerprint_and_helper(node: NodeEnv) -> None:
    out = run_ok(node)
    assert f"host_key: ssh-ed25519 {HOST_KEY_BLOB}\n" in out
    assert f"host_key_fingerprint: {FINGERPRINT}\n" in out
    assert "helper_version: 9.8.7\n" in out
    assert re.search(r"helper_sha256: [0-9a-f]{64}\n", out)
    assert "BEFORE the first connection" in out
    assert_no_secrets(out)


def test_the_fingerprint_comes_from_ssh_keygen_of_the_host_key_file(node: NodeEnv) -> None:
    run_ok(node)
    assert any(
        c == f"ssh-keygen -lf {node.p('etc/ssh/ssh_host_ed25519_key.pub')} -E sha256"
        for c in node.calls()
    )


@pytest.mark.parametrize(
    "content",
    [
        None,  # missing
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ root@x\n",
        "ssh-ed25519 AAAA root@x\n",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "!" * 43 + "\n",
        "",
    ],
)
def test_a_missing_or_odd_host_key_fails_loudly(node: NodeEnv, content: str | None) -> None:
    pub = node.p("etc/ssh/ssh_host_ed25519_key.pub")
    if content is None:
        pub.unlink()
    else:
        pub.write_text(content)
    res = node.run(node.bootstrap())
    assert res.returncode == 1
    assert "host key" in res.stderr or "ed25519" in res.stderr


# ---------------------------------------------------------------------------
# idempotence
# ---------------------------------------------------------------------------


def test_second_run_changes_nothing_and_says_so(node: NodeEnv) -> None:
    run_ok(node)
    before = node.snapshot()
    node.log.write_text("")
    out = run_ok(node)
    assert "nothing changed" in out
    assert "changed (" not in out
    assert node.snapshot() == before
    for tool in ("useradd", "usermod", "apt-get", "visudo"):
        assert node.tool_calls(tool) == [], tool
    assert all(c.startswith("systemctl is-active") for c in node.tool_calls("systemctl"))
    assert node.leftovers() == []


def test_second_run_still_prints_the_host_key(node: NodeEnv) -> None:
    run_ok(node)
    out = run_ok(node)
    assert f"host_key: ssh-ed25519 {HOST_KEY_BLOB}" in out
    assert "helper_version: 9.8.7" in out


def test_drift_in_modes_is_repaired_and_reported(node: NodeEnv) -> None:
    run_ok(node)
    node.authorized_keys.chmod(0o666)
    node.helper.chmod(0o777)
    node.p("etc/telemt").chmod(0o755)
    out = run_ok(node)
    assert node.meta(node.authorized_keys) == "644 root:root"
    assert node.meta(node.helper) == "755 root:root"
    assert node.meta(node.p("etc/telemt")) == "750 root:telemt"
    assert out.count("fixed mode/owner") == 3


def test_a_changed_helper_is_replaced(node: NodeEnv) -> None:
    run_ok(node)
    node.helper.write_bytes(b"#!/bin/sh\necho evil\n")
    node.helper.chmod(0o777)
    out = run_ok(node)
    assert node.helper.read_bytes() == HELPER_TEXT
    assert node.meta(node.helper) == "755 root:root"
    assert "updated /usr/local/sbin/mtpanel-node" in out


def plant_sudoers(node: NodeEnv, text: str) -> None:
    # the script installs sudoers as 0440; root writes through that mode, a normal user cannot
    node.sudoers.chmod(0o640)
    node.sudoers.write_text(text)


def test_a_changed_sudoers_is_replaced_through_visudo(node: NodeEnv) -> None:
    run_ok(node)
    plant_sudoers(node, "mtpanel ALL=(ALL) NOPASSWD: ALL\n")
    node.log.write_text("")
    run_ok(node)
    assert "NOPASSWD: ALL" not in node.sudoers.read_text()
    assert len(node.tool_calls("visudo")) == 1


# ---------------------------------------------------------------------------
# sudoers is never left broken
# ---------------------------------------------------------------------------


def test_failing_visudo_leaves_no_sudoers_file(node: NodeEnv) -> None:
    node.extra_env["FAKE_VISUDO_FAIL"] = "1"
    res = node.run(node.bootstrap())
    assert res.returncode == 1
    assert "rejected by the check" in res.stderr
    assert not node.sudoers.exists()
    assert list(node.sudoers.parent.glob("*")) == []  # not even a temp file
    assert node.leftovers() == []
    # nothing after the sudoers step ran
    assert not node.authorized_keys.exists()
    assert node.tool_calls("visudo")


def test_failing_visudo_keeps_the_existing_sudoers_file(node: NodeEnv) -> None:
    run_ok(node)
    good = node.sudoers.read_bytes()
    plant_sudoers(node, "# something else\n")
    keep = node.sudoers.read_bytes()
    node.extra_env["FAKE_VISUDO_FAIL"] = "1"
    res = node.run(node.bootstrap())
    assert res.returncode == 1
    assert node.sudoers.read_bytes() == keep != good
    assert [p.name for p in node.sudoers.parent.iterdir()] == ["mtpanel"]


def test_a_failing_rename_leaves_no_temp_file(node: NodeEnv) -> None:
    node.extra_env["FAKE_MV_FAIL"] = f"{node.root}/etc/sudoers.d/mtpanel"
    res = node.run(node.bootstrap())
    assert res.returncode == 1
    assert not node.sudoers.exists()
    assert node.leftovers() == []


# ---------------------------------------------------------------------------
# an existing authorized_keys is never replaced silently
# ---------------------------------------------------------------------------


def prepare_existing_keys(node: NodeEnv, content: str, *, user_exists: bool = True) -> Path:
    if user_exists:
        node.extra_env["FAKE_USERS"] = "telemt mtpanel"
        node.extra_env["FAKE_UNLOCKED"] = "1"
    path = node.authorized_keys
    path.parent.mkdir(parents=True)
    path.write_text(content)
    # a node as the script itself leaves it (755 dirs, 644 file; ownership is root:root in the
    # stubbed view): the test user's umask (002 on Debian) must not change what "already right"
    # looks like.
    for existing in (path.parent.parent, path.parent, path):
        existing.chmod(0o755 if existing.is_dir() else 0o644)
    return path


@pytest.mark.parametrize("user_exists", [True, False])
def test_different_authorized_keys_stops_with_a_diff(node: NodeEnv, user_exists: bool) -> None:
    other = make_key(seed=77, comment="someone@else")
    path = prepare_existing_keys(node, other + "\n", user_exists=user_exists)
    before = node.snapshot()
    res = node.run(node.bootstrap())
    assert res.returncode == 3
    assert "already exists and differs" in res.stderr
    assert "--force" in res.stderr
    assert f"-{other}" in res.stderr and f"+{KEY_LINE}" in res.stderr  # a unified diff
    assert node.snapshot() == before  # NOTHING was changed, not even the helper
    assert path.read_text() == other + "\n"
    for tool in ("useradd", "usermod", "apt-get", "visudo"):
        assert node.tool_calls(tool) == [], tool
    assert node.leftovers() == []


def test_force_replaces_the_file_and_keeps_a_copy(node: NodeEnv) -> None:
    other = make_key(seed=77, comment="someone@else")
    path = prepare_existing_keys(node, other + "\n")
    res = node.run(node.bootstrap(), "--force")
    assert res.returncode == 0, res.stderr
    assert path.read_text() == KEY_LINE + "\n"
    assert (path.parent / "authorized_keys.mtpanel-prev").read_text() == other + "\n"
    assert "--force" in res.stderr  # a warning says what happens
    assert node.meta(path) == "644 root:root"


def test_identical_authorized_keys_is_not_a_conflict(node: NodeEnv) -> None:
    path = prepare_existing_keys(node, KEY_LINE + "\n")
    out = run_ok(node)
    assert path.read_text() == KEY_LINE + "\n"
    assert not [ln for ln in out.splitlines() if ln.startswith("  - ") and "authorized_keys" in ln]
    assert not (path.parent / "authorized_keys.mtpanel-prev").exists()


def test_a_symlinked_authorized_keys_is_refused(node: NodeEnv) -> None:
    node.extra_env["FAKE_USERS"] = "telemt mtpanel"
    ssh = node.p("home/mtpanel/.ssh")
    ssh.mkdir(parents=True)
    target = node.root.parent / "elsewhere"
    target.write_text("x\n")
    (ssh / "authorized_keys").symlink_to(target)
    res = node.run(node.bootstrap())
    assert res.returncode == 2
    assert "symlink" in res.stderr
    assert target.read_text() == "x\n"


def test_an_authorized_keys_that_is_a_directory_is_refused(node: NodeEnv) -> None:
    node.extra_env["FAKE_USERS"] = "telemt mtpanel"
    node.p("home/mtpanel/.ssh/authorized_keys").mkdir(parents=True)
    res = node.run(node.bootstrap())
    assert res.returncode == 2


# ---------------------------------------------------------------------------
# refusals (nothing is changed)
# ---------------------------------------------------------------------------


def assert_refused(node: NodeEnv, res, code: int = 2) -> None:  # type: ignore[no-untyped-def]
    assert res.returncode == code, (res.stdout, res.stderr)
    for tool in ("useradd", "usermod", "apt-get", "visudo"):
        assert node.tool_calls(tool) == [], tool
    assert not node.helper.exists() and not node.sudoers.exists()
    assert not node.p("etc/telemt").exists()


def test_refuses_without_root(node: NodeEnv) -> None:
    res = node.run(node.bootstrap(), env={"MTPANEL_PROVISION_EUID": "1000"})
    assert_refused(node, res)
    assert "must run as root" in res.stderr


@pytest.mark.parametrize(
    "os_id", ["fedora", "centos", "arch", "alpine", "rhel", "opensuse", "", "debian-ish"]
)
def test_refuses_other_distributions(node: NodeEnv, os_id: str) -> None:
    node.p("etc/os-release").write_text(f"ID={os_id}\n")
    res = node.run(node.bootstrap())
    assert_refused(node, res)
    assert "only Debian and Ubuntu" in res.stderr


@pytest.mark.parametrize("line", ["ID=debian", 'ID="debian"', "ID='ubuntu'", "ID=ubuntu"])
def test_accepts_debian_and_ubuntu(node: NodeEnv, line: str) -> None:
    node.p("etc/os-release").write_text(f"NAME=x\n{line}\nID_LIKE=debian\n")
    assert node.run(node.bootstrap()).returncode == 0


def test_id_like_debian_is_not_enough(node: NodeEnv) -> None:
    node.p("etc/os-release").write_text("ID=linuxmint\nID_LIKE=ubuntu debian\n")
    assert_refused(node, node.run(node.bootstrap()))


def test_missing_os_release_is_refused(node: NodeEnv) -> None:
    node.p("etc/os-release").unlink()
    assert_refused(node, node.run(node.bootstrap()))


def test_refuses_without_systemd(node: NodeEnv) -> None:
    node.p("run/systemd/system").rmdir()
    res = node.run(node.bootstrap())
    assert_refused(node, res)
    assert "systemd" in res.stderr


def test_refuses_without_apt(tmp_path: Path) -> None:
    env = make_node(tmp_path, omit=("apt-get",))
    res = env.run(env.bootstrap())
    assert res.returncode == 2
    assert "apt-get is missing" in res.stderr
    assert not env.helper.exists()


UFW_ALLOW_443 = "Status: active\n\nTo   Action   From\n--   ------   ----\n22/tcp   ALLOW   Anywhere\n443/tcp   ALLOW   Anywhere"
UFW_ALLOW_BOTH = UFW_ALLOW_443 + "\n8443/tcp   ALLOW   Anywhere"


def test_active_ufw_without_the_ports_is_refused(node: NodeEnv) -> None:
    node.extra_env["FAKE_UFW_STATUS"] = "Status: active\n\n22/tcp   ALLOW   Anywhere"
    res = node.run(node.bootstrap())
    assert_refused(node, res)
    assert "ufw is active" in res.stderr and "443 8443" in res.stderr
    assert "ufw allow 443/tcp" in res.stderr
    assert "Nothing was changed" in res.stderr


def test_active_ufw_with_only_one_port_names_the_missing_one(node: NodeEnv) -> None:
    node.extra_env["FAKE_UFW_STATUS"] = UFW_ALLOW_443
    res = node.run(node.bootstrap())
    assert_refused(node, res)
    assert "port(s) 8443" in res.stderr and "443 8443" not in res.stderr


@pytest.mark.parametrize(
    "deny", ["443/tcp   DENY   Anywhere", "4430/tcp   ALLOW   Anywhere", "1443   ALLOW   Anywhere"]
)
def test_ufw_rules_that_do_not_allow_the_port_do_not_count(node: NodeEnv, deny: str) -> None:
    node.extra_env["FAKE_UFW_STATUS"] = "Status: active\n" + deny + "\n8443/tcp   ALLOW   Anywhere"
    assert_refused(node, node.run(node.bootstrap()))


def test_active_ufw_with_both_ports_is_fine(node: NodeEnv) -> None:
    node.extra_env["FAKE_UFW_STATUS"] = UFW_ALLOW_BOTH
    assert node.run(node.bootstrap()).returncode == 0


def test_inactive_ufw_is_ignored(node: NodeEnv) -> None:
    node.extra_env["FAKE_UFW_STATUS"] = "Status: inactive"
    assert node.run(node.bootstrap()).returncode == 0


def test_ports_come_from_the_generated_script(tmp_path: Path) -> None:
    allowed = make_node(tmp_path / "a")
    allowed.extra_env["FAKE_UFW_STATUS"] = UFW_ALLOW_443
    assert allowed.run(allowed.bootstrap(firewall_ports=[443])).returncode == 0
    refused = make_node(tmp_path / "b")
    refused.extra_env["FAKE_UFW_STATUS"] = "Status: active\n8443/tcp   ALLOW   Anywhere"
    assert_refused(refused, refused.run(refused.bootstrap(firewall_ports=[443])))


def test_firewalld_without_the_ports_is_refused(node: NodeEnv) -> None:
    node.extra_env.update(FAKE_FIREWALLD_STATE="running", FAKE_FIREWALLD_PORTS="22/tcp")
    res = node.run(node.bootstrap())
    assert_refused(node, res)
    assert "firewalld is active" in res.stderr
    assert "firewall-cmd --permanent --add-port=443/tcp" in res.stderr


def test_firewalld_with_ports_or_https_service_is_fine(node: NodeEnv) -> None:
    node.extra_env.update(FAKE_FIREWALLD_STATE="running", FAKE_FIREWALLD_PORTS="443/tcp 8443/tcp")
    assert node.run(node.bootstrap()).returncode == 0


def test_firewalld_https_service_counts_for_443_only(tmp_path: Path) -> None:
    both = make_node(tmp_path / "a")
    both.extra_env.update(
        FAKE_FIREWALLD_STATE="running",
        FAKE_FIREWALLD_PORTS="8443/tcp",
        FAKE_FIREWALLD_SERVICES="ssh https",
    )
    assert both.run(both.bootstrap()).returncode == 0
    only_https = make_node(tmp_path / "b")
    only_https.extra_env.update(
        FAKE_FIREWALLD_STATE="running", FAKE_FIREWALLD_PORTS="", FAKE_FIREWALLD_SERVICES="ssh https"
    )
    assert_refused(only_https, only_https.run(only_https.bootstrap()))


def test_stopped_firewalld_is_ignored(node: NodeEnv) -> None:
    node.extra_env.update(FAKE_FIREWALLD_STATE="not running", FAKE_FIREWALLD_PORTS="")
    assert node.run(node.bootstrap()).returncode == 0


def test_unknown_option_is_refused(node: NodeEnv) -> None:
    res = node.run(node.bootstrap(), "--frobnicate")
    assert res.returncode == 2
    assert "unknown option" in res.stderr
    assert not node.helper.exists()


def test_help_prints_usage_and_changes_nothing(node: NodeEnv) -> None:
    res = node.run(node.bootstrap(), "--help")
    assert res.returncode == 0
    assert "--self-delete" in res.stdout and "--force" in res.stdout and "--check" in res.stdout
    assert not node.helper.exists()


def test_check_mode_changes_nothing(node: NodeEnv) -> None:
    before = node.snapshot()
    res = node.run(node.bootstrap(), "--check")
    assert res.returncode == 0, res.stderr
    assert "nothing was changed" in res.stdout
    assert node.snapshot() == before
    for tool in ("useradd", "usermod", "apt-get", "visudo"):
        assert node.tool_calls(tool) == []


def test_check_mode_still_refuses(node: NodeEnv) -> None:
    node.p("etc/os-release").write_text("ID=fedora\n")
    assert node.run(node.bootstrap(), "--check").returncode == 2


# ---------------------------------------------------------------------------
# packages and time
# ---------------------------------------------------------------------------


def test_no_apt_when_everything_is_installed(node: NodeEnv) -> None:
    run_ok(node)
    assert node.tool_calls("apt-get") == []


def test_missing_packages_are_installed_with_apt(tmp_path: Path) -> None:
    env = make_node(tmp_path, omit=("sudo", "visudo", "nft", "sshd"))
    (env.root / "lib/systemd/systemd-timesyncd").unlink()
    env.extra_env["FAKE_ACTIVE"] = ""
    res = env.run(env.bootstrap())
    assert res.returncode == 0, res.stderr
    installs = [c for c in env.tool_calls("apt-get") if " install " in c]
    assert installs == [
        "apt-get install -y --no-install-recommends sudo nftables openssh-server systemd-timesyncd"
    ]
    assert "installed packages: sudo nftables openssh-server systemd-timesyncd" in res.stdout
    assert ("systemctl enable --now systemd-timesyncd.service") in env.calls()


def test_timesyncd_is_not_installed_when_chrony_runs(tmp_path: Path) -> None:
    env = make_node(tmp_path)
    (env.root / "lib/systemd/systemd-timesyncd").unlink()
    env.extra_env["FAKE_ACTIVE"] = "chrony.service"
    res = env.run(env.bootstrap())
    assert res.returncode == 0, res.stderr
    assert env.tool_calls("apt-get") == []
    assert "chrony.service is active (left alone)" in res.stdout
    assert not any("enable --now systemd-timesyncd" in c for c in env.calls())


def test_timesyncd_is_enabled_when_no_ntp_client_runs(tmp_path: Path) -> None:
    env = make_node(tmp_path)
    env.extra_env["FAKE_ACTIVE"] = ""
    res = env.run(env.bootstrap())
    assert res.returncode == 0, res.stderr
    assert "systemctl enable --now systemd-timesyncd.service" in env.calls()
    assert "enabled systemd-timesyncd" in res.stdout


def test_a_failing_apt_get_is_an_error(tmp_path: Path) -> None:
    env = make_node(tmp_path, omit=("nft",))
    env.extra_env["FAKE_FAIL"] = "apt-get:install *"
    res = env.run(env.bootstrap())
    assert res.returncode == 1
    assert "could not install" in res.stderr
    assert not env.helper.exists()


def test_journald_is_restarted_only_when_its_file_changed(node: NodeEnv) -> None:
    run_ok(node)
    assert "systemctl restart systemd-journald.service" in node.calls()
    node.log.write_text("")
    run_ok(node)
    assert "systemctl restart systemd-journald.service" not in node.calls()


def test_old_python_is_refused(node: NodeEnv, tmp_path: Path) -> None:
    fake = node.bin / "python3"
    fake.unlink()
    fake.write_text("#!/bin/sh\nexit 1\n")
    fake.chmod(0o755)
    res = node.run(node.bootstrap())
    assert res.returncode == 2
    assert "3.11" in res.stderr


# ---------------------------------------------------------------------------
# integrity of the embedded helper
# ---------------------------------------------------------------------------


def test_a_damaged_helper_blob_is_detected_before_anything_depends_on_it(node: NodeEnv) -> None:
    text = node.bootstrap().text
    assert "fake helper" in text
    damaged = text.replace("# fake helper", "# fake hElper", 1)
    res = node.run(node.script_file(damaged))
    assert res.returncode == 1
    assert "checksum mismatch" in res.stderr
    assert "Nothing was installed" in res.stderr
    assert not node.helper.exists()
    assert not node.sudoers.exists()
    assert not node.authorized_keys.exists()
    assert node.leftovers() == []


def test_a_truncated_script_does_not_install_a_partial_helper(node: NodeEnv) -> None:
    text = node.bootstrap().text
    cut = text.replace("print('mtpanel-node 9.8.7'", "print('mtpanel-node 9.8.8'", 1)
    res = node.run(node.script_file(cut))
    assert res.returncode == 1
    assert not node.helper.exists()


def test_an_existing_good_helper_survives_a_damaged_script(node: NodeEnv) -> None:
    run_ok(node)
    text = node.bootstrap().text.replace("# fake helper", "# fake hElper", 1)
    res = node.run(node.script_file(text))
    assert res.returncode == 1
    assert node.helper.read_bytes() == HELPER_TEXT


# ---------------------------------------------------------------------------
# self-delete and the test seam
# ---------------------------------------------------------------------------


def test_self_delete_removes_the_script_after_success(node: NodeEnv) -> None:
    script = node.script_file(node.bootstrap())
    res = node.run(script, "--self-delete")
    assert res.returncode == 0
    assert not script.exists()
    assert "removed itself" in res.stdout


def test_without_self_delete_the_script_stays(node: NodeEnv) -> None:
    script = node.script_file(node.bootstrap())
    assert node.run(script).returncode == 0
    assert script.exists()


def test_self_delete_keeps_the_script_on_failure(node: NodeEnv) -> None:
    script = node.script_file(node.bootstrap())
    node.extra_env["FAKE_VISUDO_FAIL"] = "1"
    res = node.run(script, "--self-delete")
    assert res.returncode == 1
    assert script.exists()


def test_self_delete_keeps_the_script_when_refused(node: NodeEnv) -> None:
    script = node.script_file(node.bootstrap())
    node.p("etc/os-release").write_text("ID=fedora\n")
    assert node.run(script, "--self-delete").returncode == 2
    assert script.exists()


def test_self_delete_also_after_a_run_that_changed_nothing(node: NodeEnv) -> None:
    run_ok(node)
    script = node.script_file(node.bootstrap())
    assert node.run(script, "--self-delete").returncode == 0
    assert not script.exists()


def test_the_test_seams_exist_only_behind_the_prefix() -> None:
    from mtpanel.provision.bootstrap import render_bootstrap
    from tests.unit.test_provision_support import FAKE_ASSETS

    text = render_bootstrap(
        node_name="n", hub_awg_ip=HUB, ssh_public_key=SSH_KEY, generated_at=1, assets=FAKE_ASSETS
    ).text
    assert 'if [ -n "$ROOT" ] && [ -n "${MTPANEL_PROVISION_EUID:-}" ]' in text
    # without the prefix the PATH is fixed, whatever the caller exported
    assert (
        'if [ -z "$ROOT" ]; then\n  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
        in text
    )
    # no tool is taken from an environment variable
    assert "MTPANEL_SYSTEMCTL" not in text and "MTPANEL_VISUDO" not in text


def test_no_secret_in_any_output(node: NodeEnv) -> None:
    res = node.run(node.bootstrap())
    assert_no_secrets(res.stdout, res.stderr, node.log.read_text())
