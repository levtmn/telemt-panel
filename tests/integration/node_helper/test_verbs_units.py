"""install-unit and activate: unit files, legacy rename, lock file, symlink switch, 3 versions."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import pytest

from tests.integration.node_helper.support import UNITS_DIR, NodeRig, load_helper

helper = load_helper()
NAMES = tuple(helper.UNIT_TEMPLATES)
LEGACY_UNIT = (
    b"[Unit]\nDescription=old telemt\n[Service]\nExecStart=/usr/local/bin/telemt /etc/telemt.toml\n"
)


def units(rig: NodeRig) -> Path:
    return rig.path("/etc/systemd/system")


def run_install(rig: NodeRig, **env: str) -> object:
    return rig.run("install-unit", **env)


def modes(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# --- install-unit -------------------------------------------------------------------------


def test_install_unit_writes_the_four_units_from_the_templates(rig: NodeRig) -> None:
    result = rig.run("install-unit")
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().splitlines() == [
        "ok install-unit",
        "written: " + ",".join(NAMES),
    ]
    for name in NAMES:
        assert (units(rig) / name).read_bytes() == (UNITS_DIR / name).read_bytes()
        assert modes(units(rig) / name) == 0o644
    assert sorted(p.name for p in units(rig).iterdir()) == sorted(NAMES)


def test_install_unit_systemctl_sequence(rig: NodeRig) -> None:
    rig.run("install-unit")
    assert rig.calls_of("systemctl") == [
        ["daemon-reload"],
        ["enable", "mtpanel-nft.service"],
        ["enable", "--now", "mtpanel-expire.timer"],
    ]


def test_install_unit_never_starts_or_restarts_telemt(rig: NodeRig) -> None:
    rig.run("install-unit")
    flat = [a for call in rig.calls_of("systemctl") for a in call]
    assert "telemt.service" not in flat


def test_install_unit_creates_the_lock_file_and_directories(rig: NodeRig) -> None:
    import shutil

    for d in ("/etc/telemt", "/etc/mtpanel-node", "/var/lib/telemt"):
        shutil.rmtree(rig.path(d))
    assert rig.run("install-unit").returncode == 0
    lock = rig.path("/etc/telemt/telemt.toml.lock")
    assert lock.is_file() and modes(lock) == 0o600 and lock.stat().st_size == 0
    assert modes(rig.path("/etc/telemt")) == 0o750
    assert modes(rig.path("/etc/telemt/access")) == 0o700
    assert modes(rig.path("/var/lib/telemt")) == 0o700
    assert modes(rig.path("/etc/mtpanel-node")) == 0o700


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to chown")
def test_install_unit_gives_telemt_its_lock_file_and_directories(rig: NodeRig) -> None:
    env = {"MTPANEL_NODE_TELEMT_UID": "4242", "MTPANEL_NODE_TELEMT_GID": "4343"}
    assert rig.run("install-unit", **env).returncode == 0
    for path, owner in (
        ("/etc/telemt/telemt.toml.lock", (4242, 4343)),
        ("/etc/telemt/access", (4242, 4343)),
        ("/var/lib/telemt", (4242, 4343)),
        ("/etc/telemt", (0, 4343)),  # root:telemt
        ("/etc/mtpanel-node", (0, 0)),
    ):
        st = rig.path(path).stat()
        assert (st.st_uid, st.st_gid) == owner, path


def test_install_unit_repairs_modes_but_keeps_the_lock_file_content(rig: NodeRig) -> None:
    rig.path("/etc/telemt").chmod(0o755)
    rig.path("/etc/telemt/access").chmod(0o755)
    lock = rig.path("/etc/telemt/telemt.toml.lock")
    lock.write_bytes(b"held-by-telemt")
    lock.chmod(0o644)
    assert rig.run("install-unit").returncode == 0
    assert modes(rig.path("/etc/telemt")) == 0o750
    assert modes(rig.path("/etc/telemt/access")) == 0o700
    assert modes(lock) == 0o600
    assert lock.read_bytes() == b"held-by-telemt"


def test_install_unit_does_not_touch_the_files_inside_telemt_directories(rig: NodeRig) -> None:
    access = rig.path("/etc/telemt/access/access.toml")
    access.write_bytes(b"[access.users]\n")
    access.chmod(0o600)
    rig.run("install-unit")
    assert access.read_bytes() == b"[access.users]\n"
    assert modes(access) == 0o600


def test_install_unit_is_idempotent(rig: NodeRig) -> None:
    assert rig.run("install-unit").returncode == 0
    before = {n: (units(rig) / n).stat() for n in NAMES}
    time.sleep(0.05)
    again = rig.run("install-unit")
    assert again.returncode == 0
    assert again.stdout.decode().splitlines() == ["ok install-unit", "written: none"]
    for name in NAMES:
        after = (units(rig) / name).stat()
        assert (after.st_ino, after.st_mtime_ns) == (before[name].st_ino, before[name].st_mtime_ns)
    assert rig.calls_of("systemctl").count(["daemon-reload"]) == 2  # still reloads: cheap and safe


def test_a_legacy_telemt_unit_is_renamed_not_deleted(rig: NodeRig) -> None:
    (units(rig) / "telemt.service").write_bytes(LEGACY_UNIT)
    result = rig.run("install-unit")
    assert result.returncode == 0
    assert (units(rig) / "telemt.service.legacy").read_bytes() == LEGACY_UNIT
    assert (units(rig) / "telemt.service").read_bytes() == (
        UNITS_DIR / "telemt.service"
    ).read_bytes()
    assert b"telemt.service.legacy" in result.stdout


def test_a_second_legacy_copy_gets_a_numbered_name(rig: NodeRig) -> None:
    (units(rig) / "telemt.service.legacy").write_bytes(b"first")
    (units(rig) / "telemt.service").write_bytes(LEGACY_UNIT)
    assert rig.run("install-unit").returncode == 0
    assert (units(rig) / "telemt.service.legacy").read_bytes() == b"first"
    assert (units(rig) / "telemt.service.legacy.1").read_bytes() == LEGACY_UNIT


def test_ten_legacy_copies_are_a_refusal(rig: NodeRig) -> None:
    suffixes = ["", ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8", ".9"]
    for suffix in suffixes:
        (units(rig) / f"telemt.service.legacy{suffix}").write_bytes(b"x")
    (units(rig) / "telemt.service").write_bytes(LEGACY_UNIT)
    assert rig.run("install-unit").returncode == 1
    assert (units(rig) / "telemt.service").read_bytes() == LEGACY_UNIT  # not lost


def test_a_masked_unit_symlink_is_moved_aside(rig: NodeRig) -> None:
    (units(rig) / "telemt.service").symlink_to("/dev/null")
    assert rig.run("install-unit").returncode == 0
    assert (units(rig) / "telemt.service.legacy").is_symlink()
    assert not (units(rig) / "telemt.service").is_symlink()


def test_a_managed_unit_with_other_content_is_replaced_without_a_legacy_copy(rig: NodeRig) -> None:
    (units(rig) / "telemt.service").write_bytes(
        (helper.MANAGED_MARKER + "\n[Service]\nUser=root\n").encode()
    )
    assert rig.run("install-unit").returncode == 0
    assert (units(rig) / "telemt.service").read_bytes() == (
        UNITS_DIR / "telemt.service"
    ).read_bytes()
    assert not (units(rig) / "telemt.service.legacy").exists()


def test_other_helper_units_with_foreign_content_are_overwritten_in_place(rig: NodeRig) -> None:
    (units(rig) / "mtpanel-nft.service").write_bytes(b"[Service]\nExecStart=/bin/false\n")
    assert rig.run("install-unit").returncode == 0
    assert (units(rig) / "mtpanel-nft.service").read_bytes() == (
        UNITS_DIR / "mtpanel-nft.service"
    ).read_bytes()


def test_install_unit_leaves_no_temp_files(rig: NodeRig) -> None:
    rig.run("install-unit")
    assert not [p for p in units(rig).iterdir() if ".tmp." in p.name]


def test_systemctl_failure_is_reported_after_the_files_are_in_place(rig: NodeRig) -> None:
    rig.set_rules([{"tool": "systemctl", "match": ["daemon-reload"], "rc": 1}])
    result = rig.run("install-unit")
    assert result.returncode == 1
    assert b"daemon-reload failed" in result.stderr
    assert (units(rig) / "telemt.service").exists()


def test_a_group_writable_unit_directory_is_refused(rig: NodeRig) -> None:
    units(rig).chmod(0o775)
    result = rig.run("install-unit")
    assert result.returncode == 1
    assert not (units(rig) / "telemt.service").exists()
    assert rig.calls_of("systemctl") == []


def test_a_symlinked_lock_file_is_not_followed(rig: NodeRig, tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"keep")
    target.chmod(0o644)
    rig.path("/etc/telemt/telemt.toml.lock").symlink_to(target)
    result = rig.run("install-unit")
    assert result.returncode == 1
    assert target.read_bytes() == b"keep"
    assert modes(target) == 0o644  # the link target is not chmod-ed


# --- activate -----------------------------------------------------------------------------


def make_version(rig: NodeRig, version: str, mtime: float | None = None, mode: int = 0o755) -> Path:
    directory = rig.path(f"/opt/telemt/versions/{version}")
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / "telemt"
    binary.write_bytes(b"#!/bin/sh\nexit 0\n")
    binary.chmod(mode)
    directory.chmod(0o755)
    if mtime is not None:
        os.utime(directory, (mtime, mtime))
    return directory


def current(rig: NodeRig) -> str | None:
    link = rig.path("/opt/telemt/current")
    return os.readlink(link) if link.is_symlink() else None


def installed(rig: NodeRig) -> list[str]:
    return sorted(p.name for p in rig.path("/opt/telemt/versions").iterdir())


def test_activate_switches_the_relative_symlink_and_restarts(rig: NodeRig) -> None:
    make_version(rig, "3.5.11")
    result = rig.run("activate", "3.5.11")
    assert result.returncode == 0, result.stderr
    assert current(rig) == "versions/3.5.11"
    assert (rig.path("/opt/telemt/current") / "telemt").is_file()  # what ExecStart resolves
    assert result.stdout.decode().strip() == "ok activate 3.5.11 previous=none pruned=none"
    assert rig.calls_of("systemctl") == [["restart", "telemt.service"]]


def test_activate_reports_the_previous_version(rig: NodeRig) -> None:
    make_version(rig, "3.5.10")
    make_version(rig, "3.5.11")
    rig.run("activate", "3.5.10")
    result = rig.run("activate", "3.5.11")
    assert b"previous=3.5.10" in result.stdout
    assert current(rig) == "versions/3.5.11"


def test_activating_an_uninstalled_version_changes_nothing(rig: NodeRig) -> None:
    make_version(rig, "3.5.10")
    rig.run("activate", "3.5.10")
    rig.clear_calls()
    result = rig.run("activate", "3.5.11")
    assert result.returncode == 3
    assert current(rig) == "versions/3.5.10"
    assert rig.calls_of("systemctl") == []


def test_activating_the_current_version_again_is_harmless(rig: NodeRig) -> None:
    make_version(rig, "3.5.11")
    assert rig.run("activate", "3.5.11").returncode == 0
    again = rig.run("activate", "3.5.11")
    assert again.returncode == 0
    assert b"previous=3.5.11" in again.stdout
    assert installed(rig) == ["3.5.11"]


@pytest.mark.parametrize("mode", [0o644, 0o000, 0o666, 0o757, 0o775])
def test_activate_refuses_a_binary_that_is_not_a_root_executable(rig: NodeRig, mode: int) -> None:
    make_version(rig, "3.5.11", mode=mode)
    result = rig.run("activate", "3.5.11")
    assert result.returncode == 1
    assert current(rig) is None
    assert rig.calls_of("systemctl") == []


def test_activate_refuses_a_symlinked_binary(rig: NodeRig, tmp_path: Path) -> None:
    directory = rig.path("/opt/telemt/versions/3.5.11")
    directory.mkdir()
    (directory / "telemt").symlink_to("/bin/true")
    assert rig.run("activate", "3.5.11").returncode == 1
    assert current(rig) is None


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to chown")
def test_activate_refuses_a_binary_owned_by_someone_else(rig: NodeRig) -> None:
    directory = make_version(rig, "3.5.11")
    os.chown(directory / "telemt", 4242, 4242)
    assert rig.run("activate", "3.5.11").returncode == 1
    assert current(rig) is None


def test_activate_refuses_when_current_is_a_real_directory(rig: NodeRig) -> None:
    make_version(rig, "3.5.11")
    rig.path("/opt/telemt/current").mkdir()
    result = rig.run("activate", "3.5.11")
    assert result.returncode == 1
    assert (
        rig.path("/opt/telemt/current").is_dir()
        and not rig.path("/opt/telemt/current").is_symlink()
    )


def test_restart_failure_is_reported_but_the_switch_stays(rig: NodeRig) -> None:
    make_version(rig, "3.5.11")
    rig.set_rules([{"tool": "systemctl", "match": ["restart"], "rc": 1}])
    result = rig.run("activate", "3.5.11")
    assert result.returncode == 1
    assert b"restart failed" in result.stderr
    assert current(rig) == "versions/3.5.11"


def test_activate_leaves_no_temp_symlink(rig: NodeRig) -> None:
    make_version(rig, "3.5.11")
    rig.run("activate", "3.5.11")
    assert sorted(p.name for p in rig.path("/opt/telemt").iterdir()) == ["current", "versions"]


# --- keep 3 versions ----------------------------------------------------------------------


def seed(rig: NodeRig, versions: list[str], now: float = 1_000_000.0) -> None:
    for i, version in enumerate(versions):
        make_version(rig, version, mtime=now + i * 100)


def test_prune_keeps_three_the_new_one_the_previous_one_and_the_newest_other(rig: NodeRig) -> None:
    seed(rig, ["3.5.1", "3.5.2", "3.5.3", "3.5.4", "3.5.5"])
    rig.run("activate", "3.5.3")  # makes 3.5.3 current (also prunes: keeps 3.5.3 + newest 2)
    seed(rig, ["3.5.1", "3.5.2"])  # re-create the pruned old ones for the scenario
    for i, version in enumerate(["3.5.1", "3.5.2", "3.5.3", "3.5.4", "3.5.5"]):
        os.utime(rig.path(f"/opt/telemt/versions/{version}"), (1_000_000 + i * 100,) * 2)
    result = rig.run("activate", "3.5.5")
    assert result.returncode == 0
    assert installed(rig) == ["3.5.3", "3.5.4", "3.5.5"]
    assert b"pruned=3.5.1,3.5.2" in result.stdout or b"pruned=3.5.2,3.5.1" in result.stdout


def test_prune_never_removes_the_current_or_previous_even_when_they_are_the_oldest(
    rig: NodeRig,
) -> None:
    seed(rig, ["3.5.1", "3.5.2", "3.5.3", "3.5.4", "3.5.5"])
    os.symlink("versions/3.5.1", rig.path("/opt/telemt/current"))
    result = rig.run("activate", "3.5.2")
    assert result.returncode == 0
    names = installed(rig)
    assert "3.5.1" in names and "3.5.2" in names  # previous and new, whatever their age
    assert len(names) == 3
    assert "3.5.5" in names  # the newest other fills the third slot


def test_prune_does_not_run_below_the_limit(rig: NodeRig) -> None:
    seed(rig, ["3.5.1", "3.5.2"])
    rig.run("activate", "3.5.2")
    assert installed(rig) == ["3.5.1", "3.5.2"]


def test_prune_ignores_things_that_are_not_version_directories(
    rig: NodeRig, tmp_path: Path
) -> None:
    seed(rig, ["3.5.1", "3.5.2", "3.5.3", "3.5.4"])
    versions = rig.path("/opt/telemt/versions")
    (versions / "latest").symlink_to("3.5.4")
    (versions / "3.5.2.bak").mkdir()
    (versions / "README").write_text("x")
    (versions / "9.9.9").symlink_to(tmp_path)  # a symlink named like a version
    rig.run("activate", "3.5.4")
    assert (versions / "latest").is_symlink()
    assert (versions / "3.5.2.bak").is_dir()
    assert (versions / "README").is_file()
    assert (versions / "9.9.9").is_symlink() and list(tmp_path.iterdir()) is not None
    assert not (versions / "3.5.1").exists()


def test_prune_leaves_a_version_with_unexpected_content_alone(rig: NodeRig) -> None:
    seed(rig, ["3.5.1", "3.5.2", "3.5.3", "3.5.4"])
    odd = rig.path("/opt/telemt/versions/3.5.1")
    (odd / "nested").mkdir()
    (odd / "nested" / "file").write_text("keep me")
    rig.run("activate", "3.5.4")
    assert (odd / "nested" / "file").read_text() == "keep me"


def test_prune_removes_leftover_temp_files_inside_an_old_version(rig: NodeRig) -> None:
    seed(rig, ["3.5.1", "3.5.2", "3.5.3", "3.5.4"])
    old = rig.path("/opt/telemt/versions/3.5.1")
    (old / ".telemt.tmp.1.abcd").write_bytes(b"partial")
    os.utime(old, (1_000_000.0, 1_000_000.0))  # writing the file made it look new
    rig.run("activate", "3.5.4")
    assert not rig.path("/opt/telemt/versions/3.5.1").exists()


def test_prune_ties_on_mtime_prefer_the_higher_version(rig: NodeRig) -> None:
    for version in ("3.5.1", "3.5.2", "3.5.3", "3.5.4"):
        make_version(rig, version, mtime=1_000_000.0)
    rig.run("activate", "3.5.4")
    assert installed(rig) == ["3.5.2", "3.5.3", "3.5.4"]


def test_version_ordering_is_numeric_not_lexicographic(rig: NodeRig) -> None:
    for version in ("3.5.9", "3.5.10", "3.5.11", "3.5.2"):
        make_version(rig, version, mtime=1_000_000.0)
    rig.run("activate", "3.5.2")
    assert installed(rig) == ["3.5.10", "3.5.11", "3.5.2"]
