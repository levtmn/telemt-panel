"""Environment overrides exist only in test mode (MTPANEL_NODE_ROOT set); root checks."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from tests.integration.node_helper.support import InProc, load_helper

helper = load_helper()


@pytest.mark.parametrize("root", ["/", "//", "///", "relative/dir", "./x", "tmp"])
def test_bad_root_is_refused(root: str, tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    result = proc.call("facts", env={"MTPANEL_NODE_ROOT": root})
    assert result.code == 2
    assert proc.commands == []


def test_root_with_control_characters_is_refused(tmp_path: Path) -> None:
    result = InProc(tmp_path).call("facts", env={"MTPANEL_NODE_ROOT": "/tmp/a\nb"})
    assert result.code == 2


def test_empty_root_means_production_paths() -> None:
    cfg = helper.Settings({"MTPANEL_NODE_ROOT": ""})
    assert cfg.test_mode is False
    assert cfg.path("/etc/telemt") == "/etc/telemt"
    assert cfg.root_uid == 0


def test_trailing_slashes_of_root_are_stripped() -> None:
    cfg = helper.Settings({"MTPANEL_NODE_ROOT": "/tmp/node//"})
    assert cfg.path("/etc/telemt") == "/tmp/node/etc/telemt"


OVERRIDES = {
    "MTPANEL_NODE_SYSTEMCTL": "/evil/systemctl",
    "MTPANEL_NODE_SETPRIV": "/evil/setpriv",
    "MTPANEL_NODE_NFT": "/evil/nft",
    "MTPANEL_NODE_JOURNALCTL": "/evil/journalctl",
    "MTPANEL_NODE_TIMEOUT": "/evil/timeout",
    "MTPANEL_NODE_UFW": "/evil/ufw",
    "MTPANEL_NODE_FIREWALL_CMD": "/evil/firewall-cmd",
    "MTPANEL_NODE_NOW": "5",
    "MTPANEL_NODE_API_URL": "http://127.0.0.1:1",
    "MTPANEL_NODE_UID_CHECK": "0",
    "MTPANEL_NODE_SWEEP_BUDGET": "0.01",
    "MTPANEL_NODE_HTTP_TIMEOUT": "0.01",
    "MTPANEL_NODE_LOCK_WAIT": "0.01",
    "MTPANEL_NODE_TELEMT_UID": "4242",
    "MTPANEL_NODE_TELEMT_GID": "4242",
    "MTPANEL_NODE_HUB_IP": "192.0.2.1",
}


def test_no_override_is_honoured_without_a_root_prefix() -> None:
    cfg = helper.Settings(OVERRIDES)
    assert cfg.test_mode is False
    for name in ("systemctl", "setpriv", "nft", "journalctl", "timeout", "ufw", "firewall-cmd"):
        assert not cfg.tool(name).startswith("/evil"), name
    assert abs(cfg.now() - time.time()) < 5
    assert cfg.uid_check is True
    assert cfg.number("MTPANEL_NODE_SWEEP_BUDGET", 50.0) == 50.0
    assert cfg.number("MTPANEL_NODE_HTTP_TIMEOUT", 5.0) == 5.0
    assert cfg.number("MTPANEL_NODE_LOCK_WAIT", 120.0) == 120.0
    assert cfg.child_env().keys() == {"PATH", "LC_ALL", "LANG", "SYSTEMD_COLORS"}


def test_sweep_ignores_the_api_url_without_a_root_prefix() -> None:
    cfg = helper.Settings({"MTPANEL_NODE_API_URL": "http://127.0.0.1:1"})
    assert helper._sweep_base_url(cfg, 9091) == "http://127.0.0.1:9091"


def test_telemt_ids_ignore_overrides_without_a_root_prefix() -> None:
    cfg = helper.Settings({"MTPANEL_NODE_TELEMT_UID": "4242", "MTPANEL_NODE_TELEMT_GID": "4242"})
    try:
        uid, gid = cfg.telemt_ids()
    except helper.HelperError as exc:  # no telemt user in the test container
        assert exc.code == 3
    else:
        assert (uid, gid) != (4242, 4242)


def test_overrides_are_honoured_with_a_root_prefix() -> None:
    cfg = helper.Settings({**OVERRIDES, "MTPANEL_NODE_ROOT": "/tmp/x"})
    assert cfg.test_mode is True
    assert cfg.tool("systemctl") == "/evil/systemctl"
    assert cfg.tool("firewall-cmd") == "/evil/firewall-cmd"
    assert cfg.now() == 5
    assert cfg.uid_check is False
    assert cfg.number("MTPANEL_NODE_SWEEP_BUDGET", 50.0) == 0.01
    assert cfg.telemt_ids() == (4242, 4242)


def test_child_env_forwards_test_variables_only_in_test_mode() -> None:
    env = {"MTPANEL_NODE_ROOT": "/tmp/x", "MTPANEL_FAKE_DIR": "/f", "SECRET_TOKEN": "x"}
    child = helper.Settings(env).child_env()
    assert child["MTPANEL_FAKE_DIR"] == "/f"
    assert child["MTPANEL_NODE_ROOT"] == "/tmp/x"
    assert "SECRET_TOKEN" not in child
    assert helper.Settings({"MTPANEL_FAKE_DIR": "/f"}).child_env().get("MTPANEL_FAKE_DIR") is None


@pytest.mark.parametrize("bad", ["abc", "", "1e999999999999", "-", "9" * 20 + "x"])
def test_bad_numeric_override_falls_back_to_the_default(bad: str) -> None:
    cfg = helper.Settings({"MTPANEL_NODE_ROOT": "/tmp/x", "MTPANEL_NODE_LOCK_WAIT": bad})
    value = cfg.number("MTPANEL_NODE_LOCK_WAIT", 7.0)
    assert value == 7.0 or value == float(bad)


@pytest.mark.parametrize("bad", ["abc", "", "1.5", "0x10", "--5", "99999999999999", "1" * 40])
def test_bad_now_override_falls_back_to_the_wall_clock(bad: str) -> None:
    cfg = helper.Settings({"MTPANEL_NODE_ROOT": "/tmp/x", "MTPANEL_NODE_NOW": bad})
    assert abs(cfg.now() - time.time()) < 5


def test_now_override_accepts_plain_integers() -> None:
    cfg = helper.Settings({"MTPANEL_NODE_ROOT": "/tmp/x", "MTPANEL_NODE_NOW": "1700000000"})
    assert cfg.now() == 1_700_000_000


# --- root check ---------------------------------------------------------------------------


def _non_root(monkeypatch: pytest.MonkeyPatch, proc: InProc) -> None:
    monkeypatch.setattr(proc.helper.os, "geteuid", lambda: 1000)


def test_verbs_require_root_unless_uid_check_is_disabled_in_test_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = InProc(tmp_path)
    _non_root(monkeypatch, proc)
    refused = proc.call("facts", env={"MTPANEL_NODE_UID_CHECK": "1"})
    assert refused.code == 3
    assert "root" in refused.err
    assert proc.commands == []
    assert proc.call("facts").code == 0  # UID_CHECK=0 plus a root prefix: test mode


def test_uid_check_override_is_ignored_in_production_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = InProc(tmp_path)
    _non_root(monkeypatch, proc)
    result = proc.call("facts", env={"MTPANEL_NODE_ROOT": "", "MTPANEL_NODE_UID_CHECK": "0"})
    assert result.code == 3
    assert proc.commands == []


@pytest.mark.parametrize(
    "verb",
    ["facts", "put-config", "put-access", "put-binary", "read-config", "install-unit", "activate",
     "start", "stop", "restart", "enable", "disable", "status", "rollback-config",
     "apply-firewall", "journal"],
)  # fmt: skip
def test_every_verb_except_expire_sweep_requires_root(
    verb: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = InProc(tmp_path)
    _non_root(monkeypatch, proc)
    sha = "a" * 64
    args = {
        "put-config": [sha],
        "put-access": [sha],
        "put-binary": ["3.5.11", sha],
        "activate": ["3.5.11"],
        "journal": ["5"],
        "apply-firewall": ["--listen-port", "9091", "--mirror-port", "8443"],
    }.get(verb, [])
    result = proc.call(verb, *args, env={"MTPANEL_NODE_ROOT": "", "MTPANEL_NODE_UID_CHECK": "1"})
    assert result.code == 3
    assert proc.commands == []


def test_internal_verb_refuses_to_run_as_root_in_production_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = InProc(tmp_path)
    monkeypatch.setattr(proc.helper.os, "geteuid", lambda: 0)
    env = {"MTPANEL_NODE_INTERNAL": "1", "MTPANEL_NODE_UID_CHECK": "1"}
    result = proc.call("__install-access", "a" * 64, env=env)
    assert result.code == 3
    assert not (tmp_path / "etc" / "telemt" / "access" / "access.toml").exists()


def test_production_requires_uid_zero_whoever_runs_it(tmp_path: Path) -> None:
    """Without the root prefix the 'root-owned' check means uid 0, never the caller's uid."""
    cfg = helper.Settings({})
    assert (cfg.test_mode, cfg.root_uid, cfg.root_gid) == (False, 0, 0)
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    if os.geteuid() == 0:
        helper.require_root_dir(cfg, str(private))  # root-owned and private: accepted
    else:
        with pytest.raises(helper.HelperError) as refused:
            helper.require_root_dir(cfg, str(private))  # owned by us, not by uid 0
        assert refused.value.code == helper.EXIT_FAILED


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777, 0o722])
def test_group_or_world_writable_dir_is_refused_even_under_the_seam(
    tmp_path: Path, mode: int
) -> None:
    """The mode half of the check is as strict in test mode as in production (umask 002 trap)."""
    cfg = helper.Settings({"MTPANEL_NODE_ROOT": str(tmp_path)})
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(mode)
    with pytest.raises(helper.HelperError) as refused:
        helper.require_root_dir(cfg, str(loose))
    assert refused.value.code == helper.EXIT_FAILED
    loose.chmod(0o755)
    helper.require_root_dir(cfg, str(loose))
