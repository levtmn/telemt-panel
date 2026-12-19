"""The embedded unit templates equal deploy/node/units/* byte for byte and follow design 1.4."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import re
import shutil
import subprocess

import pytest

from tests.integration.node_helper.support import UNITS_DIR, load_helper

helper = load_helper()
NAMES = ("telemt.service", "mtpanel-nft.service", "mtpanel-expire.service", "mtpanel-expire.timer")


def _unit(name: str) -> str:
    return (UNITS_DIR / name).read_text(encoding="utf-8")


def _section(text: str, section: str) -> list[str]:
    lines: list[str] = []
    inside = False
    for line in text.splitlines():
        if line.startswith("["):
            inside = line == f"[{section}]"
            continue
        if inside and line.strip() and not line.startswith("#"):
            lines.append(line)
    return lines


def test_templates_cover_exactly_the_four_units() -> None:
    assert set(helper.UNIT_TEMPLATES) == set(NAMES)
    assert {p.name for p in UNITS_DIR.iterdir()} == set(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_template_equals_file_byte_for_byte(name: str) -> None:
    on_disk = (UNITS_DIR / name).read_bytes()
    assert helper.UNIT_TEMPLATES[name].encode() == on_disk
    assert on_disk.endswith(b"\n") and not on_disk.endswith(b"\n\n")
    assert b"\r" not in on_disk


@pytest.mark.parametrize("name", NAMES)
def test_every_unit_carries_the_managed_marker_on_the_first_line(name: str) -> None:
    assert _unit(name).splitlines()[0].startswith(helper.MANAGED_MARKER)


TELEMT_FLAGS = [
    "User=telemt",
    "ExecStart=/opt/telemt/current/telemt /etc/telemt/telemt.toml",
    "WorkingDirectory=/var/lib/telemt",
    "Environment=RUST_LOG=info,telemt::links=off",
    "AmbientCapabilities=CAP_NET_BIND_SERVICE",
    "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
    "LimitNOFILE=1048576",
    "Restart=always",
    "RestartSec=3",
    "ProtectSystem=strict",
    "ReadWritePaths=/etc/telemt/access /etc/telemt/telemt.toml.lock /var/lib/telemt",
    "NoNewPrivileges=yes",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
    "UMask=0077",
]


@pytest.mark.parametrize("flag", TELEMT_FLAGS)
def test_telemt_service_has_every_hardening_flag_of_design_1_4(flag: str) -> None:
    assert flag in _section(_unit("telemt.service"), "Service")


def test_telemt_service_has_no_awg_dependency() -> None:
    text = _unit("telemt.service")
    assert "awg" not in text.lower()
    unit = _section(text, "Unit")
    assert not [ln for ln in unit if ln.startswith(("Requires=", "BindsTo=", "PartOf="))]
    assert not [ln for ln in unit if ln.startswith("After=") and "awg" in ln]


def test_telemt_service_has_exactly_one_value_per_key() -> None:
    keys = [ln.split("=", 1)[0] for ln in _section(_unit("telemt.service"), "Service")]
    assert len(keys) == len(set(keys))


def test_nft_service_is_a_oneshot_before_telemt() -> None:
    text = _unit("mtpanel-nft.service")
    assert "Before=telemt.service" in _section(text, "Unit")
    service = _section(text, "Service")
    assert "Type=oneshot" in service
    assert "RemainAfterExit=yes" in service
    assert "ExecStart=/usr/sbin/nft -f /etc/mtpanel-node/nft.conf" in service
    assert "WantedBy=multi-user.target" in _section(text, "Install")


def test_expire_timer_cadence_is_every_minute_at_second_5() -> None:
    timer = _section(_unit("mtpanel-expire.timer"), "Timer")
    assert "OnCalendar=*:*:05" in timer
    assert "AccuracySec=1s" in timer
    assert "Persistent=false" in timer
    assert "WantedBy=timers.target" in _section(_unit("mtpanel-expire.timer"), "Install")


def test_expire_service_runs_the_sweep_as_telemt_with_hardening() -> None:
    service = _section(_unit("mtpanel-expire.service"), "Service")
    assert "User=telemt" in service
    assert "ExecStart=/usr/local/sbin/mtpanel-node expire-sweep" in service
    assert "Type=oneshot" in service
    assert "NoNewPrivileges=yes" in service
    assert "ProtectSystem=strict" in service
    assert "ReadWritePaths=/var/lib/telemt" in service
    assert "IPAddressDeny=any" in service
    assert "IPAddressAllow=localhost" in service
    timeout = next(ln for ln in service if ln.startswith("TimeoutStartSec="))
    # the sweep budget is 50 s: the unit must outlive it but not run into the next minute
    assert 50 < int(timeout.split("=")[1]) < 60


def test_expire_service_timeout_exceeds_the_sweep_budget_constant() -> None:
    assert helper.SWEEP_BUDGET_SECONDS == 50.0
    assert helper.SWEEP_HTTP_TIMEOUT == 5.0


def _own_problems(output: str) -> list[str]:
    """The ``systemd-analyze verify`` lines about THIS repo's unit files.

    verify also loads and judges the units these ones pull in, so a host unit (for example
    /etc/systemd/system/xray-canary.service) can show up in the output. Only a line that starts
    with one of our unit paths or names concerns us; "is not executable" is expected because the
    helper is installed on the node, not on the machine running the tests.
    """
    prefixes = tuple(str(UNITS_DIR / n) for n in NAMES) + NAMES
    return [
        line
        for line in output.splitlines()
        if line.strip()
        and line.startswith(prefixes)
        and "is not executable: No such file or directory" not in line
    ]


def test_own_problems_ignores_host_units_but_not_ours() -> None:
    ours = f"{UNITS_DIR / 'telemt.service'}:12: Unknown key name 'Bogus' in section 'Service'"
    by_name = "mtpanel-nft.service: Failed to create ... : Invalid argument"
    host = "/etc/systemd/system/xray-canary.service:17: Special user nobody configured, not safe!"
    noise = (
        f"{UNITS_DIR / 'telemt.service'}: Command /x is not executable: No such file or directory"
    )
    assert _own_problems("\n".join([host, ours, "", noise, by_name])) == [ours, by_name]
    assert _own_problems(host) == []


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze missing")
def test_systemd_analyze_verify_finds_no_syntax_problem(tmp_path: object) -> None:
    out = subprocess.run(  # noqa: S603
        ["systemd-analyze", "verify", *[str(UNITS_DIR / n) for n in NAMES]],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert _own_problems(out.stdout + out.stderr) == []


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze missing")
def test_timer_calendar_expression_fires_at_second_5_of_each_minute() -> None:
    out = subprocess.run(
        ["systemd-analyze", "calendar", "--iterations=3", "*:*:05"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    nexts = re.findall(r"Next elapse: \w+ (\S+ \S+)", out.stdout) + re.findall(
        r"Iter\. #\d+: \w+ (\S+ \S+)", out.stdout
    )
    assert nexts
    assert all(t.endswith(":05") for t in nexts)


def test_render_unit_substitutes_the_nft_path_only_outside_test_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg_test = helper.Settings({"MTPANEL_NODE_ROOT": "/tmp/x"})
    assert (
        helper.render_unit(cfg_test, "mtpanel-nft.service")
        == helper.UNIT_TEMPLATES["mtpanel-nft.service"]
    )
    cfg = helper.Settings({})
    monkeypatch.setattr(helper.os.path, "exists", lambda p: p == "/sbin/nft")
    assert "ExecStart=/sbin/nft -f /etc/mtpanel-node/nft.conf" in helper.render_unit(
        cfg, "mtpanel-nft.service"
    )
    # other units are never touched
    assert helper.render_unit(cfg, "telemt.service") == helper.UNIT_TEMPLATES["telemt.service"]
