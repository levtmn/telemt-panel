"""Parsers of the helper output into typed results."""

from __future__ import annotations

import json

import pytest

from mtpanel.ssh import results as r
from mtpanel.ssh.errors import ProtocolError

SHA = "ab" * 32
SECRET = "00112233445566778899aabbccddeeff"


def facts_json(**over: object) -> str:
    base: dict[str, object] = {
        "helper_version": "1.0.0",
        "arch": "aarch64",
        "kernel": "6.1.0",
        "systemd_version": 252,
        "listening_ports": [22, 443, "x", True],
        "firewall": {"ufw": {"active": False}},
        "telemt_unit": {"known": True},
        "telemt": {
            "layout": "managed",
            "current_version": "3.5.11",
            "versions": ["3.5.10", "3.5.11", 5],
            "config_sha256": SHA,
            "config_prev_sha256": None,
            "access_sha256": SHA,
            "legacy_config_sha256": None,
        },
        "sudo": {"present": True},
    }
    base.update(over)
    return json.dumps(base) + "\n"


def test_facts_happy_path() -> None:
    facts = r.parse_facts(facts_json())
    assert facts.helper_version == "1.0.0"
    assert facts.arch == "aarch64"
    assert facts.systemd_version == 252
    assert facts.sudo_present is True
    assert facts.layout == "managed"
    assert facts.current_version == "3.5.11"
    assert facts.installed_versions == ("3.5.10", "3.5.11")
    assert facts.config_sha256 == SHA
    assert facts.config_prev_sha256 is None
    assert facts.listening_ports == (22, 443)  # bool and str entries dropped
    assert facts.raw["kernel"] == "6.1.0"
    assert "raw" not in repr(facts)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[1,2]",
        "null",
        '"x"',
        "{",
        "{}",
        '{"helper_version": ""}',
        '{"helper_version": 5, "telemt": {}}',
        '{"helper_version": "1"}',
        '{"helper_version": "1", "telemt": []}',
        "[" * 100000,
    ],
)
def test_facts_rejects_malformed_output(text: str) -> None:
    with pytest.raises(ProtocolError):
        r.parse_facts(text)


def test_facts_error_never_echoes_the_output() -> None:
    with pytest.raises(ProtocolError) as info:
        r.parse_facts(f"garbage {SECRET}")
    assert SECRET not in str(info.value)


def test_facts_tolerates_missing_optional_sections() -> None:
    facts = r.parse_facts(json.dumps({"helper_version": "1.0.0", "telemt": {}}))
    assert facts.sudo_present is False
    assert facts.installed_versions == ()
    assert facts.listening_ports == ()
    assert facts.telemt_unit == {}


def test_status_happy_path_and_active_flag() -> None:
    text = json.dumps(
        {
            "unit": "telemt.service",
            "ActiveState": "active",
            "SubState": "running",
            "LoadState": "loaded",
            "UnitFileState": "enabled",
            "MainPID": 7,
            "NRestarts": 2,
            "ExecMainStatus": 0,
            "ActiveEnterTimestamp": "t",
        }
    )
    status = r.parse_status(text)
    assert (status.main_pid, status.n_restarts, status.exec_main_status) == (7, 2, 0)
    assert status.active is True
    inactive = r.parse_status(json.dumps({"unit": "u", "ActiveState": "failed", "MainPID": ""}))
    assert inactive.active is False
    assert inactive.main_pid is None


@pytest.mark.parametrize(
    "text", ["", "x", "[]", "{}", '{"unit": 1, "ActiveState": "a"}', '{"unit": "u"}']
)
def test_status_rejects_malformed(text: str) -> None:
    with pytest.raises(ProtocolError):
        r.parse_status(text)


def test_put_binary_checks_the_echo() -> None:
    ok = f"ok put-binary 3.5.11 {SHA}\nversion: telemt 3.5.11\n"
    res = r.parse_put_binary(ok, version="3.5.11", sha=SHA)
    assert res.reported_version == "telemt 3.5.11"
    for bad in (
        "",
        "ok\n",
        f"ok put-binary 3.5.12 {SHA}\n",
        f"ok put-binary 3.5.11 {'cd' * 32}\n",
        f"nope put-binary 3.5.11 {SHA}\n",
    ):
        with pytest.raises(ProtocolError):
            r.parse_put_binary(bad, version="3.5.11", sha=SHA)


def test_put_binary_version_line_is_scrubbed() -> None:
    out = f"ok put-binary 3.5.11 {SHA}\nversion: telemt {SECRET}\n"
    assert SECRET not in r.parse_put_binary(out, version="3.5.11", sha=SHA).reported_version


def test_put_file_distinguishes_unchanged() -> None:
    assert r.parse_put_file(f"ok put-config {SHA}\n", verb="put-config", sha=SHA).unchanged is False
    unchanged = r.parse_put_file(f"ok put-config {SHA} unchanged\n", verb="put-config", sha=SHA)
    assert unchanged.unchanged is True
    for bad in (
        "",
        f"ok put-access {SHA}\n",
        f"ok put-config {'cd' * 32}\n",
        f"ok put-config {SHA} extra\n",
    ):
        with pytest.raises(ProtocolError):
            r.parse_put_file(bad, verb="put-config", sha=SHA)


def test_read_config_and_journal_hide_their_payload_from_repr() -> None:
    cfg = r.parse_read_config(f"api_auth = {SECRET}\n")
    assert SECRET not in repr(cfg)
    assert "chars hidden" in repr(cfg)
    j = r.parse_journal(f"line ee{SECRET}\nsecond\n", limit=10)
    assert SECRET not in "".join(j.lines)
    assert SECRET not in repr(j)
    assert len(j.lines) == 2


def test_journal_keeps_only_the_last_n_lines() -> None:
    text = "".join(f"l{i}\n" for i in range(10))
    assert r.parse_journal(text, limit=3).lines == ("l7", "l8", "l9")


def test_action_checks_the_exact_confirmation() -> None:
    assert r.parse_action("ok restart\n", expected="ok restart").verb == "restart"
    for bad in ("", "ok start\n", "okay restart\n", "ok restart extra\n"):
        with pytest.raises(ProtocolError):
            r.parse_action(bad, expected="ok restart")


def test_install_unit_parsing() -> None:
    res = r.parse_install_unit("ok install-unit\nwritten: a.service,b.timer\nlegacy: renamed x\n")
    assert res.written == ("a.service", "b.timer")
    assert res.legacy_renamed is True
    none = r.parse_install_unit("ok install-unit\nwritten: none\n")
    assert none.written == ()
    assert none.legacy_renamed is False
    for bad in ("", "ok\n", "written: x\n", "ok install-unit\nwritten: a;b\n"):
        with pytest.raises(ProtocolError):
            r.parse_install_unit(bad)


def test_activate_parsing() -> None:
    res = r.parse_activate(
        "ok activate 3.5.11 previous=3.5.10 pruned=3.5.8,3.5.9\n", version="3.5.11"
    )
    assert (res.version, res.previous, res.pruned) == ("3.5.11", "3.5.10", ("3.5.8", "3.5.9"))
    first = r.parse_activate("ok activate 3.5.11 previous=none pruned=none\n", version="3.5.11")
    assert first.previous is None
    assert first.pruned == ()
    for bad in (
        "",
        "ok activate 3.5.12 previous=none pruned=none\n",
        "ok activate 3.5.11 previous=weird pruned=none\n",
        "ok activate 3.5.11 previous=none pruned=a,b\n",
        "ok activate 3.5.11\n",
    ):
        with pytest.raises(ProtocolError):
            r.parse_activate(bad, version="3.5.11")


def test_firewall_confirmation_must_echo_the_arguments() -> None:
    good = "ok apply-firewall listen=9091 mirror=8443 ips=2\n"
    res = r.parse_firewall(good, listen_port=9091, mirror_port=8443, mirror_ip_count=2)
    assert (res.listen_port, res.mirror_port, res.mirror_ip_count) == (9091, 8443, 2)
    for kw in ({"listen_port": 1}, {"mirror_port": 1}, {"mirror_ip_count": 1}):
        params = {"listen_port": 9091, "mirror_port": 8443, "mirror_ip_count": 2, **kw}
        with pytest.raises(ProtocolError):
            r.parse_firewall(good, **params)
    with pytest.raises(ProtocolError):
        r.parse_firewall("", listen_port=9091, mirror_port=8443, mirror_ip_count=2)
