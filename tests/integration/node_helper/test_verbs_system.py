"""systemctl verbs, status, journal, apply-firewall and facts."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import json
import re
import stat
from pathlib import Path
from typing import Any

import pytest

from mtpanel.shadow.script import render_nft_conf as shadow_render
from tests.integration.node_helper.support import FAKE_SECRET, HELPER, NodeRig, sha

# --- start / stop / restart / enable / disable --------------------------------------------


@pytest.mark.parametrize("verb", ["start", "stop", "restart", "enable", "disable"])
def test_systemctl_verbs_call_exactly_one_systemctl_on_telemt(rig: NodeRig, verb: str) -> None:
    result = rig.run(verb)
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().strip() == f"ok {verb}"
    assert rig.calls_of("systemctl") == [[verb, "telemt.service"]]


@pytest.mark.parametrize("verb", ["start", "stop", "restart", "enable", "disable"])
def test_systemctl_verb_failure_is_exit_1_with_a_masked_one_line_reason(
    rig: NodeRig, verb: str
) -> None:
    rig.set_rules(
        [
            {
                "tool": "systemctl",
                "match": [verb],
                "rc": 5,
                "stderr": f"Failed secret={FAKE_SECRET}\nmore\n",
            }
        ]
    )
    result = rig.run(verb)
    assert result.returncode == 1
    assert FAKE_SECRET.encode() not in result.stderr
    assert result.stderr.decode().startswith(
        f"mtpanel-node: systemctl {verb} failed (rc=5): Failed"
    )
    assert result.stderr.count(b"\n") == 1


def test_systemctl_verbs_work_over_ssh(rig: NodeRig) -> None:
    assert rig.run(ssh="restart").returncode == 0
    assert rig.calls_of("systemctl") == [["restart", "telemt.service"]]


# --- status -------------------------------------------------------------------------------


def test_status_is_json_with_numbers_as_numbers(rig: NodeRig) -> None:
    rig.set_show(
        {
            "LoadState": "loaded",
            "ActiveState": "active",
            "SubState": "running",
            "UnitFileState": "enabled",
            "MainPID": "1234",
            "NRestarts": "2",
            "ExecMainStatus": "0",
            "ActiveEnterTimestamp": "Wed 2026-11-04 10:00:00 UTC",
        }
    )
    result = rig.run("status")
    assert result.returncode == 0
    data = json.loads(result.stdout)
    assert data == {
        "unit": "telemt.service",
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": "running",
        "UnitFileState": "enabled",
        "MainPID": 1234,
        "NRestarts": 2,
        "ExecMainStatus": 0,
        "ActiveEnterTimestamp": "Wed 2026-11-04 10:00:00 UTC",
    }
    [call] = rig.calls_of("systemctl")
    assert call[:3] == ["show", "telemt.service", "--no-pager"]


def test_status_failure_is_exit_1(rig: NodeRig) -> None:
    rig.set_rules([{"tool": "systemctl", "match": ["show"], "rc": 1}])
    assert rig.run("status").returncode == 1


def test_status_survives_garbage_numbers(rig: NodeRig) -> None:
    rig.set_show({"MainPID": "not-a-number", "NRestarts": "-1"})
    data = json.loads(rig.run("status").stdout)
    assert data["MainPID"] == "not-a-number"
    assert data["NRestarts"] == "-1"


# --- journal ------------------------------------------------------------------------------


def test_journal_returns_the_last_n_lines(rig: NodeRig) -> None:
    rig.set_journal("\n".join(f"line {i}" for i in range(1, 21)) + "\n")
    result = rig.run("journal", "5")
    assert result.returncode == 0
    assert result.stdout.decode().splitlines() == [f"line {i}" for i in range(16, 21)]
    [call] = rig.calls_of("journalctl")
    assert call == [
        "-u", "telemt.service", "-n", "5", "--no-pager", "--no-hostname", "-o", "short-iso",
    ]  # fmt: skip


def test_journal_masks_secrets(rig: NodeRig) -> None:
    rig.set_journal(
        f"a ee{FAKE_SECRET} b\nc secret={FAKE_SECRET}&x=1\n"
        f"d {FAKE_SECRET.upper()}\ntg://proxy?secret=dd{FAKE_SECRET}\nplain line\n"
    )
    out = rig.run("journal", "500").stdout.decode()
    assert not re.search(r"[0-9a-fA-F]{32}", out)
    assert "plain line" in out
    assert out.count("[masked]") >= 4


def test_journal_truncates_long_lines(rig: NodeRig) -> None:
    rig.set_journal("z" * 5000 + "\n")
    [line] = rig.run("journal", "1").stdout.decode().splitlines()
    assert len(line) == 1000


def test_journal_failure_is_exit_1(rig: NodeRig) -> None:
    rig.set_rules([{"tool": "journalctl", "match": [], "rc": 1}])
    assert rig.run("journal", "5").returncode == 1


@pytest.mark.parametrize("n", ["1", "500"])
def test_journal_boundaries(rig: NodeRig, n: str) -> None:
    rig.set_journal("x\n")
    assert rig.run("journal", n).returncode == 0


@pytest.mark.parametrize("n", ["0", "501"])
def test_journal_out_of_range_never_reaches_journalctl(rig: NodeRig, n: str) -> None:
    assert rig.run("journal", n).returncode == 2
    assert rig.calls_of("journalctl") == []


def test_journal_never_returns_more_lines_than_asked_even_if_journalctl_does(rig: NodeRig) -> None:
    rig.set_rules(
        [{"tool": "journalctl", "match": [], "stdout": "\n".join(str(i) for i in range(50)) + "\n"}]
    )
    assert len(rig.run("journal", "7").stdout.splitlines()) == 7


# --- apply-firewall -----------------------------------------------------------------------


def nft_conf(rig: NodeRig) -> Path:
    return rig.path("/etc/mtpanel-node/nft.conf")


def expected_conf(ips: list[str], *, api: int = 9091, mirror: int = 8443) -> str:
    return (
        shadow_render(
            hub_awg_ip="10.66.0.1",
            api_port=api,
            mirror_cidrs=[f"{ip}/{32 if '.' in ip else 128}" for ip in ips],
            mirror_port=mirror,
        )
        + "\n"
    )


def firewall(rig: NodeRig, *extra: str, api: str = "9091", mirror: str = "8443") -> Any:
    return rig.run("apply-firewall", "--listen-port", api, "--mirror-port", mirror, *extra)


def test_apply_firewall_writes_validates_then_restarts(rig: NodeRig) -> None:
    result = firewall(rig, "--mirror-ip", "203.0.113.5", "--mirror-ip", "2001:db8::7")
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().strip() == "ok apply-firewall listen=9091 mirror=8443 ips=2"
    expected = expected_conf(["203.0.113.5", "2001:db8::7"])
    assert nft_conf(rig).read_text() == expected
    assert stat.S_IMODE(nft_conf(rig).stat().st_mode) == 0o600
    [check] = [c for c in rig.calls() if c["tool"] == "nft"]
    assert check["argv"][:2] == ["-c", "-f"]
    assert check["file"] == expected  # nft -c saw exactly the bytes that were installed
    assert rig.calls_of("systemctl") == [["restart", "mtpanel-nft.service"]]
    assert sorted(p.name for p in rig.path("/etc/mtpanel-node").iterdir()) == ["nft.conf"]


def test_apply_firewall_without_mirrors_has_no_mirror_rules(rig: NodeRig) -> None:
    assert firewall(rig).returncode == 0
    text = nft_conf(rig).read_text()
    assert text == expected_conf([])
    assert "8443" not in text


def test_apply_firewall_order_is_check_then_install_then_restart(rig: NodeRig) -> None:
    firewall(rig, "--mirror-ip", "203.0.113.5")
    tools = [c["tool"] for c in rig.calls()]
    assert tools == ["nft", "systemctl"]


def test_a_rejected_ruleset_is_never_installed_and_the_old_one_stays(rig: NodeRig) -> None:
    assert firewall(rig).returncode == 0
    old = nft_conf(rig).read_text()
    rig.clear_calls()
    rig.set_rules([{"tool": "nft", "match": ["-c"], "rc": 1, "stderr": "Error: syntax\n"}])
    result = firewall(rig, "--mirror-ip", "203.0.113.5")
    assert result.returncode == 1
    assert b"nft rejected" in result.stderr
    assert nft_conf(rig).read_text() == old
    assert sorted(p.name for p in rig.path("/etc/mtpanel-node").iterdir()) == ["nft.conf"]
    assert rig.calls_of("systemctl") == []  # nothing was restarted


def test_a_failed_restart_is_reported(rig: NodeRig) -> None:
    rig.set_rules([{"tool": "systemctl", "match": ["restart"], "rc": 1}])
    result = firewall(rig)
    assert result.returncode == 1
    assert b"mtpanel-nft.service failed" in result.stderr
    assert nft_conf(rig).exists()


def test_apply_firewall_duplicate_mirror_ips_are_collapsed(rig: NodeRig) -> None:
    firewall(rig, "--mirror-ip", "203.0.113.5", "--mirror-ip", "203.0.113.5")
    assert nft_conf(rig).read_text() == expected_conf(["203.0.113.5"])


def test_apply_firewall_creates_its_directory_with_mode_0700(rig: NodeRig) -> None:
    rig.path("/etc/mtpanel-node").rmdir()
    assert firewall(rig).returncode == 0
    assert stat.S_IMODE(rig.path("/etc/mtpanel-node").stat().st_mode) == 0o700


def test_apply_firewall_refuses_a_group_writable_directory(rig: NodeRig) -> None:
    rig.path("/etc/mtpanel-node").chmod(0o770)
    result = firewall(rig)
    assert result.returncode == 1
    assert not nft_conf(rig).exists()
    assert rig.calls() == []


def test_apply_firewall_never_filters_ssh_or_the_awg_port(rig: NodeRig) -> None:
    firewall(rig, "--mirror-ip", "203.0.113.5", api="22", mirror="8443")
    text = nft_conf(rig).read_text()
    # even if an operator names port 22 as the API port, only that port is touched
    assert "dport 22 " in text
    assert "51820" not in text


@pytest.mark.parametrize(
    "args",
    [
        ["--listen-port", "0", "--mirror-port", "8443"],
        ["--listen-port", "9091", "--mirror-port", "70000"],
        ["--listen-port", "9091", "--mirror-port", "8443", "--mirror-ip", "127.0.0.1"],
        ["--listen-port", "9091", "--mirror-port", "8443", "--mirror-ip", "0.0.0.0"],
        ["--listen-port", "9091"],
        ["--listen-port", "9091", "--mirror-port", "8443; id"],
    ],
)
def test_apply_firewall_refusals_touch_nothing(rig: NodeRig, args: list[str]) -> None:
    assert rig.run("apply-firewall", *args).returncode == 2
    assert rig.calls() == []
    assert not nft_conf(rig).exists()


def test_apply_firewall_over_ssh(rig: NodeRig) -> None:
    result = rig.run(
        ssh="apply-firewall --listen-port 9091 --mirror-port 8443 --mirror-ip 203.0.113.5"
    )
    assert result.returncode == 0
    assert nft_conf(rig).read_text() == expected_conf(["203.0.113.5"])


# --- facts --------------------------------------------------------------------------------


def facts(rig: NodeRig, **env: str) -> dict[str, Any]:
    result = rig.run("facts", **env)
    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith(b"\n") and result.stdout.count(b"\n") == 1
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    return data


def test_facts_has_every_field_design_10_2_lists(rig: NodeRig) -> None:
    data = facts(rig)
    assert set(data) >= {
        "helper_version", "helper_sha256", "arch", "libc", "os_release", "kernel",
        "systemd_version", "disk_free_bytes", "listening_ports", "firewall", "telemt_unit",
        "telemt", "python", "sudo", "euid", "now_epoch",
    }  # fmt: skip
    assert data["helper_version"] == "1.0.0"
    assert data["helper_sha256"] == sha(HELPER.read_bytes())
    assert data["systemd_version"] == 252
    assert data["python"]["version"].count(".") == 2
    assert all(isinstance(v, int) for v in data["disk_free_bytes"].values())
    assert set(data["disk_free_bytes"]) == {"opt", "etc", "var_lib"}


def test_facts_reads_os_release_and_detects_musl(rig: NodeRig) -> None:
    rig.path("/etc/os-release").write_text(
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nID=debian\n'
        'VERSION_ID="12"\nHOME_URL="https://example.org/"\nSUPPORT_URL=x\n'
    )
    data = facts(rig)
    assert data["os_release"] == {
        "PRETTY_NAME": "Debian GNU/Linux 12 (bookworm)",
        "NAME": "Debian GNU/Linux",
        "ID": "debian",
        "VERSION_ID": "12",
    }
    assert data["libc"]["name"] in {"glibc", "unknown"}
    rig.path("/lib").mkdir()
    rig.path("/lib/ld-musl-x86_64.so.1").write_text("")
    assert facts(rig)["libc"] == {"name": "musl", "version": ""}


def test_facts_lists_listening_ports_from_proc(rig: NodeRig) -> None:
    rig.path("/proc/net").mkdir(parents=True)
    rig.path("/proc/net/tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue\n"
        "   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
        "   1: 0100007F:2383 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0\n"
        "   2: 0100007F:9999 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0\n"
        "   3: garbage\n"
    )
    rig.path("/proc/net/tcp6").write_text(
        "  sl  local_address rem_address   st\n"
        "   0: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 0A x\n"
    )
    assert facts(rig)["listening_ports"] == [443, 8443, 9091]


def test_facts_firewall_state_and_rules_for_443_and_8443(rig: NodeRig) -> None:
    rig.set_rules(
        [
            {
                "tool": "ufw",
                "match": ["status"],
                "stdout": "Status: active\n\n22/tcp ALLOW Anywhere\n443/tcp DENY Anywhere\n"
                "8443/tcp ALLOW Anywhere\n4430/tcp ALLOW Anywhere\n",
            },
            {"tool": "firewall-cmd", "match": ["--state"], "stdout": "running\n"},
            {
                "tool": "firewall-cmd",
                "match": ["--list-all"],
                "stdout": "public (active)\n  services: ssh\n  ports: 443/tcp 8443/tcp\n",
            },
        ]
    )
    firewall_facts = facts(rig)["firewall"]
    assert firewall_facts["ufw"] == {
        "installed": True,
        "active": True,
        "rules": ["443/tcp DENY Anywhere", "8443/tcp ALLOW Anywhere"],
    }
    assert firewall_facts["firewalld"]["active"] is True
    assert "ports: 443/tcp 8443/tcp" in firewall_facts["firewalld"]["rules"]


def test_facts_inactive_firewalls(rig: NodeRig) -> None:
    rig.set_rules(
        [
            {"tool": "ufw", "match": ["status"], "stdout": "Status: inactive\n"},
            {"tool": "firewall-cmd", "match": ["--state"], "rc": 252, "stdout": "not running\n"},
        ]
    )
    firewall_facts = facts(rig)["firewall"]
    assert firewall_facts["ufw"]["active"] is False
    assert firewall_facts["firewalld"]["active"] is False
    assert firewall_facts["firewalld"]["rules"] == []


def test_facts_uninstalled_firewalls_are_reported_as_such(rig: NodeRig, tmp_path: Path) -> None:
    result = rig.run(
        "facts",
        MTPANEL_NODE_UFW=str(tmp_path / "missing-ufw"),
        MTPANEL_NODE_FIREWALL_CMD=str(tmp_path / "missing-fwcmd"),
    )
    data = json.loads(result.stdout)
    assert data["firewall"]["ufw"]["installed"] is False
    assert data["firewall"]["firewalld"]["installed"] is False


def test_facts_telemt_unit_and_secrets_in_exec_start_are_masked(rig: NodeRig) -> None:
    rig.set_show(
        {
            "LoadState": "loaded",
            "ActiveState": "active",
            "SubState": "running",
            "UnitFileState": "enabled",
            "FragmentPath": "/etc/systemd/system/telemt.service",
            "User": "telemt",
            "ExecStart": "{ path=/opt/telemt/current/telemt ; argv[]=/opt/telemt/current/telemt "
            f"--secret {FAKE_SECRET} /etc/telemt/telemt.toml ; ignore_errors=no ; status=0/0 }}",
        }
    )
    unit = facts(rig)["telemt_unit"]
    assert unit["known"] is True
    assert unit["user"] == "telemt"
    assert unit["active_state"] == "active"
    assert (
        unit["exec_start"] == "/opt/telemt/current/telemt --secret [masked] /etc/telemt/telemt.toml"
    )
    assert unit["managed"] is False
    assert FAKE_SECRET not in json.dumps(unit)


def test_facts_telemt_unit_managed_flag(rig: NodeRig) -> None:
    rig.run("install-unit")
    assert facts(rig)["telemt_unit"]["managed"] is True


def test_facts_when_systemctl_fails_the_rest_is_still_reported(rig: NodeRig) -> None:
    rig.set_rules([{"tool": "systemctl", "match": [], "rc": 1}])
    data = facts(rig)
    assert data["telemt_unit"]["known"] is False
    assert data["systemd_version"] is None
    assert data["arch"]


def test_facts_telemt_layout_hashes_and_versions(rig: NodeRig) -> None:
    assert facts(rig)["telemt"]["layout"] == "none"
    rig.path("/etc/telemt.toml").write_bytes(b"legacy = true\n")
    data = facts(rig)["telemt"]
    assert data["layout"] == "legacy"
    assert data["legacy_config_sha256"] == sha(b"legacy = true\n")
    rig.path("/etc/telemt/telemt.toml").write_bytes(b"a = 1\n")
    rig.path("/etc/telemt/telemt.toml.prev").write_bytes(b"a = 0\n")
    rig.path("/etc/telemt/access/access.toml").write_bytes(b"[access.users]\n")
    for version in ("3.5.9", "3.5.11"):
        d = rig.path(f"/opt/telemt/versions/{version}")
        d.mkdir()
        (d / "telemt").write_bytes(b"x")
    (rig.path("/opt/telemt/versions") / "junk").mkdir()
    rig.path("/opt/telemt/current").symlink_to("versions/3.5.11")
    data = facts(rig)["telemt"]
    assert data == {
        "layout": "managed",
        "current_version": "3.5.11",
        "versions": ["3.5.9", "3.5.11"],
        "config_sha256": sha(b"a = 1\n"),
        "config_prev_sha256": sha(b"a = 0\n"),
        "access_sha256": sha(b"[access.users]\n"),
        "legacy_config_sha256": sha(b"legacy = true\n"),
    }


def test_facts_never_prints_configuration_secrets(rig: NodeRig) -> None:
    rig.path("/etc/telemt/telemt.toml").write_text(
        f'[server.api]\nauth_header = "Bearer-top-secret"\n[access.users]\na = "{FAKE_SECRET}"\n'
    )
    rig.path("/etc/telemt/access/access.toml").write_text(f'[access.users]\na = "{FAKE_SECRET}"\n')
    out = rig.run("facts").stdout.decode()
    assert FAKE_SECRET not in out and "top-secret" not in out


def test_facts_over_ssh_is_one_json_line(rig: NodeRig) -> None:
    result = rig.run(ssh="facts")
    assert result.returncode == 0
    json.loads(result.stdout)
