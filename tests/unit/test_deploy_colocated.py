"""The colocated install profile (``install-control.sh --profile colocated``, design change
2026-11-14: the panel shares a small host with the proxy stack).

It must install strictly less than the dedicated profile, cap the panel's resources, and never
touch Caddy, the firewall, sysctl or anything the host's other owners manage.
"""

from __future__ import annotations

import configparser
import tomllib
from pathlib import Path

import pytest

from tests.unit.test_deploy_control import (  # noqa: F401
    CONTROL,
    Installer,
    installer,
    needs_python3,
    run,
)

COLOCATED = CONTROL / "colocated"
UNITS = [
    "mtpanel-backup.service",
    "mtpanel-backup.timer",
    "mtpanel-notify-failure@.service",
    "mtpanel-trial.service",
    "mtpanel-web.service",
    "mtpanel-worker.service",
]
DROPINS = [
    "mtpanel-backup.service.d/colocated.conf",
    "mtpanel-backup.timer.d/colocated.conf",
    "mtpanel-web.service.d/colocated.conf",
    "mtpanel-worker.service.d/colocated.conf",
]


def _unit(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read_string(path.read_text())
    return parser


def test_colocated_installs_only_the_panel_units_and_their_caps(installer: Installer) -> None:  # noqa: F811
    proc = installer.run("--version", "r1", "--profile", "colocated")
    assert proc.returncode == 0, proc.stderr
    system = installer.root / "etc/systemd/system"
    assert sorted(p.name for p in system.glob("*.*") if p.is_file()) == UNITS
    assert sorted(str(p.relative_to(system)) for p in system.glob("*.d/*.conf")) == DROPINS
    for dropin in DROPINS:
        assert (system / dropin).read_text() == (COLOCATED / "systemd" / dropin).read_text()

    # nothing of the dedicated VM: no Caddy drop-in, no sysctl, no firewall, one user only
    assert not (system / "caddy.service.d").exists()
    assert not (installer.root / "etc/sysctl.d").exists()
    assert installer.calls("sysctl") == []
    users = (installer.root / "etc/sysusers.d/mtpanel.conf").read_text()
    assert [ln.split()[1] for ln in users.splitlines() if ln.startswith("u ")] == ["mtpanel"]
    tmpfiles = (installer.root / "etc/tmpfiles.d/mtpanel.conf").read_text()
    assert "mtpanel-ingest" not in tmpfiles
    assert "mtpanel-upload" not in tmpfiles
    assert "/run/caddy" not in tmpfiles

    assert installer.calls("systemctl") == [
        "daemon-reload",
        "enable mtpanel-web.service mtpanel-worker.service mtpanel-backup.timer",
    ]
    # T16: the trial API is installed but never enabled or started by the installer (a reboot of
    # control would race the live telemt-trial for 10.99.0.1:7712)
    assert not any("mtpanel-trial" in call for call in installer.calls("systemctl"))
    assert not (system / "multi-user.target.wants").exists()
    assert not any(call.startswith("start") for call in installer.calls("systemctl"))
    # the uploader hook is removed from the installed backup unit (a drop-in cannot clear it)
    backup = (system / "mtpanel-backup.service").read_text()
    assert "\nOnSuccess=" not in backup
    assert "ExecStart=" in backup
    assert (
        "OnSuccess=mtpanel-upload.service"
        in (CONTROL / "systemd" / "mtpanel-backup.service").read_text()
    )
    assert "colocated profile" in proc.stdout
    assert "Nothing has been started" in proc.stdout
    assert "mtpanel-trial.service is installed but NOT enabled" in proc.stdout
    assert "systemctl enable --now mtpanel-trial.service" in proc.stdout
    assert "nftables" not in proc.stdout
    assert "GCP" not in proc.stdout


def test_colocated_uses_the_system_python(installer: Installer) -> None:  # noqa: F811
    assert installer.run("--version", "r1", "--profile", "colocated").returncode == 0
    (uv_call,) = installer.calls("uv")
    assert "UV_PYTHON_PREFERENCE=only-system" in uv_call
    assert uv_call.startswith("sync --frozen --no-dev --python 3.12")


def test_dedicated_stays_the_default_and_unknown_profiles_are_refused(
    installer: Installer,  # noqa: F811
) -> None:
    assert installer.run("--version", "r1").returncode == 0
    assert (installer.root / "etc/systemd/system/mtpanel-hubcheck.service").is_file()
    assert not (installer.root / "etc/systemd/system/mtpanel-worker.service.d").exists()
    for bad in (["--profile", "shared"], ["--profile"]):
        proc = installer.run("--version", "r2", *bad)
        assert proc.returncode != 0
        assert "profile" in proc.stderr
        assert not installer.release("r2").exists()


@pytest.mark.parametrize(
    ("unit", "memory_max", "cpu_quota"),
    [
        ("mtpanel-worker.service", "320M", "35%"),
        ("mtpanel-web.service", "220M", "25%"),
        ("mtpanel-backup.service", "300M", "30%"),
    ],
)
def test_caps_are_pinned_and_the_panel_dies_before_the_data_plane(
    unit: str, memory_max: str, cpu_quota: str
) -> None:
    service = _unit(COLOCATED / "systemd" / f"{unit}.d" / "colocated.conf")["Service"]
    assert service["MemoryMax"] == memory_max
    assert service["CPUQuota"] == cpu_quota
    assert service["MemorySwapMax"] == "0"
    assert int(service["OOMScoreAdjust"]) >= 500  # killed before telemt/haproxy (score 0)
    assert int(service["Nice"]) >= 10
    assert int(service["CPUWeight"]) <= 20  # the default weight of the other services is 100


def test_the_worker_dropin_removes_the_ingest_paths() -> None:
    # A ReadWritePaths entry that does not exist fails the unit start (ProtectSystem=strict), and
    # the ingest directories are not created in this profile.
    text = (COLOCATED / "systemd/mtpanel-worker.service.d/colocated.conf").read_text()
    lines = [ln for ln in text.splitlines() if ln.startswith("ReadWritePaths=")]
    assert lines == ["ReadWritePaths=", "ReadWritePaths=/var/lib/mtpanel /run/mtpanel"]
    created = {
        ln.split()[1]
        for ln in (COLOCATED / "tmpfiles.d/mtpanel.conf").read_text().splitlines()
        if ln.startswith("d ")
    }
    assert set(lines[1].split("=", 1)[1].split()) <= created


def test_the_backup_has_no_uploader_and_avoids_the_expiry_window() -> None:
    timer = (COLOCATED / "systemd/mtpanel-backup.timer.d/colocated.conf").read_text()
    calendars = [ln for ln in timer.splitlines() if ln.startswith("OnCalendar=")]
    assert calendars[0] == "OnCalendar="  # resets the hourly schedule
    hours = calendars[1].split()[1].split(":")[0].split(",")
    assert calendars[1].endswith(" UTC")
    # 23:30-00:30 MSK is 20:30-21:30 UTC: no run may start in hours 20 or 21
    assert not {"20", "21"} & set(hours)
    assert len(hours) == 4


def test_the_example_config_is_valid_and_small(needs_python3: None) -> None:  # noqa: F811
    proc = run(
        [
            "bash",
            str(CONTROL / "render.sh"),
            str(COLOCATED / "mtpanel.toml.example"),
            "PANEL_HOST=admin.example.com",
            "EGRESS_IP=203.0.113.10",
        ]
    )
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    data = tomllib.loads(out)
    assert "gcs_bucket" not in data["backup"]
    assert data["backup"]["keep_local_days"] == 3
    assert data["backup"]["hourly_keep"] == 4
    assert data["net"]["hub_awg_ip"] == "10.99.0.1"

    from mtpanel.config import Settings

    settings = Settings.model_validate(data)
    assert settings.backup.gcs_bucket is None
    assert str(settings.net.awg_subnet) == "10.99.0.0/24"


def test_the_caddy_stanza_opens_no_port_and_denies_other_addresses() -> None:
    text = (COLOCATED / "caddy-site.example").read_text()
    body = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert "reverse_proxy unix//run/mtpanel-web/web.sock" in body
    assert "not remote_ip @@ALLOWED_IPS@@" in body
    assert "abort @mtpanel_deny" in body
    # the prefix is passed through unchanged: the panel strips and adds it itself
    assert "handle @mtpanel {" in body
    assert "handle_path" not in body
    assert "strip_prefix" not in body
    assert "path @@PANEL_PREFIX@@ @@PANEL_PREFIX@@/*" in body
    assert "tls " not in body  # the host's Caddy owns certificates
    assert ":80" not in body
    assert ":443" not in body
    # the blocking prerequisite is spelled out, and the unsafe workaround is named as unsafe
    assert "send-proxy-v2" in text
    assert "Do NOT work around it by allowing 127.0.0.1" in text
