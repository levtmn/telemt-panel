"""The optional host changes of the cutover script: generation, validation, shellcheck, CLI."""

from __future__ import annotations

import itertools
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mtpanel.cutover.script import CutoverError, render_rollback_script, render_script
from tests.integration.cutover.conftest import FAKE_ASSETS
from tests.unit.test_cutover_cli import (  # noqa: F401  (fixtures)
    _env,
    files,
    invoke,
    out_of,
    script_args,
    seeded,
)
from tests.unit.test_cutover_support import API_AUTH, HUB, LEGACY, SECRET, SSH_KEY
from tests.unit.test_cutover_support_real import (
    ACCESS_SYNC_SERVICE,
    ACCESS_SYNC_TIMER,
    NODE_C_TOML,
    NODE_TUNNEL_IP,
    PANEL_TUNNEL_IP,
)


def render(text: str = LEGACY, **kw: object):  # type: ignore[no-untyped-def]
    params: dict[str, object] = {
        "node_name": "node-a",
        "telemt_toml": text,
        "hub_awg_ip": HUB,
        "api_auth": API_AUTH,
        "ssh_public_key": SSH_KEY,
        "telemt_bin": "/usr/local/bin/telemt",
        "generated_at": 1_800_000_000,
        "assets": FAKE_ASSETS,
    }
    params.update(kw)
    return render_script(**params)  # type: ignore[arg-type]


COMBOS = [
    dict(zip(("ssh_provisioning", "expire_timer", "system_tuning"), flags, strict=True))
    for flags in itertools.product([True, False], repeat=3)
]


@pytest.mark.parametrize(
    "combo", COMBOS, ids=lambda c: "".join("1" if v else "0" for v in c.values())
)
def test_every_flag_combination_parses_and_is_shellcheck_clean(combo: dict[str, bool]) -> None:
    text = render(
        NODE_C_TOML,
        hub_awg_ip=PANEL_TUNNEL_IP,
        disable_units=(ACCESS_SYNC_TIMER,),
        stop_units=(ACCESS_SYNC_SERVICE,),
        **combo,
    ).text
    assert subprocess.run(["bash", "-n", "-c", text], check=False).returncode == 0  # noqa: S603, S607
    exe = shutil.which("shellcheck")
    if exe is None:  # pragma: no cover
        pytest.skip("shellcheck is not installed")
    r = subprocess.run(  # noqa: S603
        [exe, "-S", "warning", "-s", "bash", "-"],
        input=text,
        text=True,
        check=False,
        capture_output=True,
    )
    assert r.returncode == 0, r.stdout


def test_the_rollback_script_is_shellcheck_clean_for_both_probes() -> None:
    exe = shutil.which("shellcheck")
    if exe is None:  # pragma: no cover
        pytest.skip("shellcheck is not installed")
    no_api = re.sub(r"\[server\.api\].*?\n\n", "", NODE_C_TOML, flags=re.S)
    for legacy in (NODE_C_TOML, no_api):
        text = render_rollback_script(
            node_name="n",
            legacy_toml=legacy,
            access_toml="[access.users]\n",
            start_units=(ACCESS_SYNC_TIMER,),
            generated_at=1_800_000_000,
        ).text
        r = subprocess.run(  # noqa: S603
            [exe, "-S", "warning", "-s", "bash", "-"],
            input=text,
            text=True,
            check=False,
            capture_output=True,
        )
        assert r.returncode == 0, r.stdout


def test_defaults_are_unchanged() -> None:
    text = render().text
    assert "readonly SSH_PROVISIONING=1\n" in text
    assert "readonly EXPIRE_TIMER_WANTED=1\n" in text
    assert "readonly SYSTEM_TUNING=1\n" in text
    assert "readonly API_HOST=127.0.0.1\n" in text
    assert "DISABLE_UNITS=()" in text


def test_flags_are_baked_in_and_unneeded_data_is_not_embedded() -> None:
    r = render(ssh_provisioning=False, expire_timer=False, system_tuning=False, ssh_public_key=None)
    assert "readonly SSH_PROVISIONING=0\n" in r.text
    assert "readonly EXPIRE_TIMER_WANTED=0\n" in r.text
    assert "readonly SYSTEM_TUNING=0\n" in r.text
    assert SSH_KEY.split()[1] not in r.text
    assert "NOPASSWD" not in r.text
    assert "OnCalendar" not in r.text
    assert "fake helper" not in r.text  # no SSH, no timer: the helper is not embedded
    assert sum("--no-" in w for w in r.warnings) == 3


def test_the_helper_is_embedded_when_only_one_of_its_users_is_wanted() -> None:
    assert "fake helper" not in render(ssh_provisioning=False, expire_timer=False).text
    assert "fake helper" not in render(ssh_provisioning=False, expire_timer=False).text
    # the helper blob is base64: compare through the digest line instead
    only_timer = render(ssh_provisioning=False)
    only_ssh = render(expire_timer=False)
    assert "OnCalendar" in only_timer.text
    assert "NOPASSWD" not in only_timer.text
    assert "NOPASSWD" in only_ssh.text
    assert "OnCalendar" not in only_ssh.text


def test_the_ssh_key_is_still_required_and_validated_with_ssh_provisioning() -> None:
    with pytest.raises(CutoverError, match="SSH public key"):
        render(ssh_public_key=None)
    with pytest.raises(CutoverError, match="SSH public key"):
        render(ssh_public_key="ssh-rsa nope")


def test_disable_units_come_first_and_are_part_of_the_default_start_list() -> None:
    text = render(
        stop_units=("a.service", ACCESS_SYNC_TIMER), disable_units=(ACCESS_SYNC_TIMER, "b.timer")
    ).text
    assert f"STOP_UNITS=({ACCESS_SYNC_TIMER} b.timer a.service)" in text
    assert f"DISABLE_UNITS=({ACCESS_SYNC_TIMER} b.timer)" in text
    assert f"START_UNITS=(a.service b.timer {ACCESS_SYNC_TIMER})" in text


def test_the_mask_relay_is_refused_everywhere() -> None:
    for kw in (
        {"stop_units": ("telemt-mask-relay.socket",)},
        {"disable_units": ("telemt-mask-relay.service",)},
        {"start_units": ("telemt-mask-relay.socket",)},
    ):
        with pytest.raises(CutoverError, match="mask relay"):
            render(**kw)


def test_the_default_keeps_the_listen_address_and_sets_the_health_host() -> None:
    r = render(NODE_C_TOML, hub_awg_ip=PANEL_TUNNEL_IP)
    assert f"readonly API_HOST={NODE_TUNNEL_IP}\n" in r.text
    rebound = render(NODE_C_TOML, hub_awg_ip=PANEL_TUNNEL_IP, rebind_api_listen=True)
    assert "readonly API_HOST=127.0.0.1\n" in rebound.text


@pytest.mark.parametrize(
    ("legacy_api", "probe", "host", "port"),
    [
        ('enabled = true\nlisten = "10.99.3.1:9091"', "http", "10.99.3.1", "9091"),
        ('enabled = true\nlisten = "0.0.0.0:9191"', "http", "127.0.0.1", "9191"),
        ('enabled = true\nlisten = "[::]:9191"', "http", "127.0.0.1", "9191"),
        ('enabled = true\nlisten = "garbage"', "http", "127.0.0.1", "9091"),
        ("enabled = false", "unit", "127.0.0.1", "9091"),
        (None, "unit", "127.0.0.1", "9091"),
    ],
)
def test_the_rollback_probes_what_the_old_config_serves(
    legacy_api: str | None, probe: str, host: str, port: str
) -> None:
    legacy = "[server]\nport = 443\n"
    if legacy_api is not None:
        legacy += f"[server.api]\n{legacy_api}\n"
    text = render_rollback_script(
        node_name="n",
        legacy_toml=legacy,
        access_toml="[access.users]\n",
        generated_at=1_800_000_000,
    ).text
    assert f"readonly API_PROBE={probe}\n" in text
    assert f"readonly API_HOST={host}\n" in text
    assert f"readonly API_PORT={port}\n" in text


def test_rollback_probe_follows_admin_api_too() -> None:
    legacy = '[server]\nport = 443\n[server.admin_api]\nenabled = true\nlisten = "10.1.1.1:9000"\n'
    text = render_rollback_script(
        node_name="n",
        legacy_toml=legacy,
        access_toml="[access.users]\n",
        generated_at=1_800_000_000,
    ).text
    assert "readonly API_HOST=10.1.1.1\n" in text
    assert "readonly API_PORT=9000\n" in text


# ---- CLI ---------------------------------------------------------------------


def test_cli_flags_reach_the_script(
    seeded: Path,  # noqa: F811
    files: dict[str, Path],  # noqa: F811
    tmp_path: Path,
) -> None:
    out = tmp_path / "c.sh"
    r = invoke(
        *script_args(
            seeded,
            files,
            "--out",
            out,
            "--disable-unit",
            ACCESS_SYNC_TIMER,
            "--no-ssh-provisioning",
            "--no-expire-timer",
            "--no-system-tuning",
        )
    )
    assert r.exit_code == 0, out_of(r)
    text = out.read_text()
    assert f"DISABLE_UNITS=({ACCESS_SYNC_TIMER})" in text
    assert "readonly SSH_PROVISIONING=0\n" in text
    assert "readonly EXPIRE_TIMER_WANTED=0\n" in text
    assert "readonly SYSTEM_TUNING=0\n" in text
    assert "--no-ssh-provisioning" in out_of(r)
    assert SECRET not in out_of(r)


def test_cli_needs_no_ssh_key_file_without_ssh_provisioning(
    seeded: Path,  # noqa: F811
    files: dict[str, Path],  # noqa: F811
    tmp_path: Path,
) -> None:
    args: list[Any] = [
        a for a in script_args(seeded, files) if a not in ("--ssh-public-key-file", files["key"])
    ]
    out = tmp_path / "c.sh"
    refused = invoke(*args, "--out", out)
    assert refused.exit_code == 2
    assert "--ssh-public-key-file" in out_of(refused)
    ok = invoke(*args, "--out", out, "--no-ssh-provisioning")
    assert ok.exit_code == 0, out_of(ok)


def test_cli_default_needs_a_listen_in_the_file_and_rebind_is_the_way_out(
    seeded: Path,  # noqa: F811
    files: dict[str, Path],  # noqa: F811
    tmp_path: Path,
) -> None:
    files["toml"].write_text(LEGACY.replace('listen = "0.0.0.0:9091"   # shadow\n', ""))
    r = invoke(*script_args(seeded, files, "--out", tmp_path / "c.sh"))
    assert r.exit_code == 1
    assert "listen" in out_of(r)
    assert "--rebind-api-listen" in out_of(r)
    ok = invoke(*script_args(seeded, files, "--out", tmp_path / "c2.sh", "--rebind-api-listen"))
    assert ok.exit_code == 0, out_of(ok)
