"""expire-sweep: wall-clock budget, user cap, flock, lock file, non-root, large files."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import fcntl
import os
import stat
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.integration.node_helper.fake_api import FakeTelemtApi, write_access, write_root_config
from tests.integration.node_helper.support import InProc, NodeRig

NOW = 1_800_000_000


def iso(offset: int) -> str:
    return datetime.fromtimestamp(NOW + offset, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def lock_path(rig: NodeRig) -> Path:
    return rig.path("/var/lib/telemt/mtpanel-expire.lock")


# --- budget -------------------------------------------------------------------------------


def test_default_limits_are_the_documented_ones() -> None:
    from tests.integration.node_helper.support import load_helper

    helper = load_helper()
    assert helper.SWEEP_BUDGET_SECONDS == 50.0
    assert helper.SWEEP_HTTP_TIMEOUT == 5.0
    assert helper.SWEEP_MAX_USERS == 2000


def test_the_wall_clock_budget_stops_the_sweep_and_the_counters_still_print(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {f"u{i}": iso(-1) for i in range(20)})
    with FakeTelemtApi() as api:
        api.default_delay = 0.3
        started = time.monotonic()
        result = rig.run(
            "expire-sweep",
            MTPANEL_NODE_NOW=str(NOW),
            MTPANEL_NODE_API_URL=api.url,
            MTPANEL_NODE_SWEEP_BUDGET="1.5",
        )
        elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert elapsed < 6  # 20 x 0.3 s = 6 s of work was cut short
    words = result.stdout.decode().split()
    disabled, errors = int(words[5]), int(words[7])
    assert words[3] == "20"  # all 20 were expired
    assert 1 <= disabled <= 6
    assert errors == 0  # no call is started with less than a second of budget left
    assert b"budget_skipped=" in result.stderr
    skipped = int(result.stderr.decode().split("budget_skipped=")[1].split()[0])
    assert skipped == 20 - disabled
    assert len(api.requests) == disabled


def test_a_hanging_api_is_cut_by_the_http_timeout_not_the_budget(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1), "b": iso(-1)})
    with FakeTelemtApi() as api:
        api.default_delay = 3.0
        started = time.monotonic()
        result = rig.run(
            "expire-sweep",
            MTPANEL_NODE_NOW=str(NOW),
            MTPANEL_NODE_API_URL=api.url,
            MTPANEL_NODE_HTTP_TIMEOUT="0.4",
            MTPANEL_NODE_SWEEP_BUDGET="30",
        )
        elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert elapsed < 3
    assert result.stdout.decode().split()[7] == "2"  # both counted as errors
    assert b"timeout=2" in result.stderr


def test_a_single_call_is_never_allowed_past_the_remaining_budget(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        api.default_delay = 4.0
        started = time.monotonic()
        result = rig.run(
            "expire-sweep",
            MTPANEL_NODE_NOW=str(NOW),
            MTPANEL_NODE_API_URL=api.url,
            MTPANEL_NODE_HTTP_TIMEOUT="30",
            MTPANEL_NODE_SWEEP_BUDGET="1.4",
        )
        elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert elapsed < 3  # the per-call timeout was clamped to the remaining budget
    assert b"timeout=1" in result.stderr


def test_a_zero_budget_attempts_nothing(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        result = rig.run(
            "expire-sweep",
            MTPANEL_NODE_NOW=str(NOW),
            MTPANEL_NODE_API_URL=api.url,
            MTPANEL_NODE_SWEEP_BUDGET="0",
        )
    assert api.requests == []
    assert result.stdout.decode().split() == [
        "checked",
        "1",
        "expired",
        "1",
        "disabled",
        "0",
        "errors",
        "0",
    ]
    assert b"budget_skipped=1" in result.stderr


# --- user cap -----------------------------------------------------------------------------


def test_at_most_2000_users_are_processed_per_run(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {f"u{i:05d}": iso(-10_000 + i) for i in range(2003)})
    with FakeTelemtApi() as api:
        result = rig.run(
            "expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url, timeout=170
        )
    assert result.returncode == 0
    assert result.stdout.decode().split() == [
        "checked",
        "2000",
        "expired",
        "2000",
        "disabled",
        "2000",
        "errors",
        "0",
    ]
    assert b"over_limit=3" in result.stderr
    assert len(api.requests) == 2000
    # the most overdue users go first; the three newest expiries wait for the next run
    assert "u02000" not in api.disabled_names and "u02002" not in api.disabled_names
    assert "u00000" in api.disabled_names


# --- flock --------------------------------------------------------------------------------


def test_a_second_sweep_is_skipped_while_the_lock_is_held(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    fd = os.open(lock_path(rig), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        with FakeTelemtApi() as api:
            result = rig.run(
                "expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url
            )
            assert result.returncode == 0
            assert result.stdout.decode().strip() == "skipped: another sweep is running"
            assert api.requests == []
    finally:
        os.close(fd)
    with FakeTelemtApi() as api:  # released: the next run works
        result = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
        assert api.disabled_names == ["a"]
    assert result.stdout.decode().startswith("checked ")


def test_overlapping_real_runs_never_post_twice(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1), "b": iso(-1)})
    with FakeTelemtApi() as api:
        api.default_delay = 0.8
        first = rig.popen("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
        deadline = time.monotonic() + 15
        while not api.requests and time.monotonic() < deadline:
            time.sleep(0.02)
        second = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
        out, _ = first.communicate(timeout=30)
    assert second.stdout.decode().strip() == "skipped: another sweep is running"
    assert out.decode().startswith("checked 2 expired 2 disabled 2")
    assert sorted(api.disabled_names) == ["a", "b"]  # exactly once each


def test_the_lock_is_released_when_the_run_ends(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(+10)})
    assert rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW)).returncode == 0
    fd = os.open(lock_path(rig), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # would raise if the helper kept it
    finally:
        os.close(fd)


def test_the_lock_file_is_private(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {})
    rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW))
    assert stat.S_IMODE(lock_path(rig).stat().st_mode) == 0o600


def test_the_lock_is_released_even_when_the_configs_are_unreadable(rig: NodeRig) -> None:
    assert rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW)).returncode == 1
    fd = os.open(lock_path(rig), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(fd)


def test_an_unusable_lock_file_does_not_disable_the_safety_net(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    lock_path(rig).symlink_to("/nonexistent/elsewhere")  # O_NOFOLLOW + dangling: open fails
    with FakeTelemtApi() as api:
        result = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
    assert result.returncode == 0
    assert api.disabled_names == ["a"]
    assert b"warning: sweep lock file unavailable" in result.stderr


def test_a_missing_state_directory_does_not_disable_the_safety_net(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    rig.path("/var/lib/telemt").rmdir()
    with FakeTelemtApi() as api:
        result = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
    assert api.disabled_names == ["a"]
    assert result.returncode == 0


# --- identity -----------------------------------------------------------------------------


def test_expire_sweep_does_not_need_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proc = InProc(tmp_path / "node")
    monkeypatch.setattr(proc.helper.os, "geteuid", lambda: 1234)
    result = proc.call("expire-sweep", env={"MTPANEL_NODE_UID_CHECK": "1"})
    assert result.code == 1  # "cannot read the telemt config": it ran, it was not refused (3)
    assert "cannot read" in result.err
    assert proc.commands == []  # and it never starts a process


def test_expire_sweep_starts_no_process_at_all(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
    assert rig.calls() == []


def test_expire_sweep_never_writes_to_the_telemt_files(rig: NodeRig) -> None:
    write_root_config(rig)
    path = write_access(rig, {"a": iso(-1)})
    root_cfg = rig.path("/etc/telemt/telemt.toml")
    before = (
        root_cfg.read_bytes(),
        path.read_bytes(),
        root_cfg.stat().st_mtime_ns,
        path.stat().st_mtime_ns,
    )
    with FakeTelemtApi() as api:  # this fake does NOT persist, so any change would be the helper's
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
    assert before == (
        root_cfg.read_bytes(),
        path.read_bytes(),
        root_cfg.stat().st_mtime_ns,
        path.stat().st_mtime_ns,
    )


def test_works_over_ssh_too(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        result = rig.run(
            ssh="expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url
        )
    assert api.disabled_names == ["a"]
    assert result.returncode == 0


# --- scale --------------------------------------------------------------------------------


def test_a_thousand_users_with_nothing_due_is_fast(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {f"user{i:04d}": iso(+3600 + i) for i in range(1000)})
    started = time.monotonic()
    result = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW))
    assert time.monotonic() - started < 5
    assert result.stdout.decode().split() == [
        "checked",
        "1000",
        "expired",
        "0",
        "disabled",
        "0",
        "errors",
        "0",
    ]


def test_a_persisting_api_disables_each_user_once_and_a_rerun_finds_nothing(rig: NodeRig) -> None:
    write_root_config(rig)
    path = write_access(rig, {f"u{i}": iso(-1) for i in range(5)})
    with FakeTelemtApi(access_path=path) as api:
        first = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
        second = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
    assert first.stdout.decode().split()[5] == "5"
    assert second.stdout.decode().split() == [
        "checked",
        "0",
        "expired",
        "0",
        "disabled",
        "0",
        "errors",
        "0",
    ]
    assert len(api.requests) == 5
