"""Time travel: the timer cadence plus expire-sweep cuts an expired user within 65 s (design 7.4).

The node clock is virtual (MTPANEL_NODE_NOW, honoured only under MTPANEL_NODE_ROOT). The panel
and the AWG tunnel do not exist in these tests: only the node's own timer, sweep and telemt API.
"""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import io
import os
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.integration.node_helper.fake_api import FakeTelemtApi, write_access, write_root_config
from tests.integration.node_helper.support import NodeRig, load_helper

MSK = ZoneInfo("Europe/Moscow")
CUT = datetime(2026, 12, 31, 23, 59, tzinfo=MSK)  # the hard cut: 23:59:00 MSK
CUT_EPOCH = int(CUT.timestamp())
BUDGET_SECONDS = 65  # design 14: <= 65 s via expire-sweep with AWG down


def stamp(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def timer_ticks(start: int, count: int) -> list[int]:
    """The timer's elapse times (OnCalendar=*:*:05): second 5 of every minute."""
    first = start - start % 60 + 5
    if first < start:
        first += 60
    return [first + 60 * i for i in range(count)]


def test_the_cut_instant_is_2359_msk_which_is_2059_utc() -> None:
    assert CUT.astimezone(UTC) == datetime(2026, 12, 31, 20, 59, tzinfo=UTC)
    assert stamp(CUT_EPOCH) == "2026-12-31T20:59:00Z"


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze missing")
def test_systemd_itself_agrees_with_the_tick_model() -> None:
    base = CUT_EPOCH - 150
    out = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "systemd-analyze",
            "calendar",
            "--iterations=8",
            f"--base-time={datetime.fromtimestamp(base, UTC):%Y-%m-%d %H:%M:%S}",
            "*:*:05",
        ],
        capture_output=True,
        text=True,
        check=False,
        # --base-time and the printed times are in the host's zone: pin it. On a host in another
        # zone (the CI runner) systemd also prints the UTC time on a separate "(in UTC):" line,
        # and the first line carries the local zone name instead of "UTC".
        env={**os.environ, "TZ": "UTC"},
    )
    assert out.returncode == 0, out.stderr
    import re

    found = re.findall(
        r"(?:Next elapse|Iter(?:ation|\.) #\d+|\(in UTC\)): \w+ "
        r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC",
        out.stdout,
    )
    ticks = [
        int(datetime.strptime(t, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC).timestamp())
        for t in found
    ]
    assert len(ticks) == 8
    assert ticks == timer_ticks(base, 8)


def test_timeline_end_to_end_through_the_real_script(rig: NodeRig) -> None:
    """Tick by tick: untouched before 23:59:00 MSK, cut at the very next tick, then idempotent."""
    write_root_config(rig, auth_header="Bearer fake")
    path = write_access(rig, {"alice": stamp(CUT_EPOCH), "bob": stamp(CUT_EPOCH + 86400)})
    ticks = timer_ticks(CUT_EPOCH - 150, 6)  # 23:56:05 .. 00:01:05 MSK
    cut_at: int | None = None
    with FakeTelemtApi(access_path=path, required_header="Bearer fake") as api:
        for tick in ticks:
            before = len(api.requests)
            result = rig.run(
                "expire-sweep", MTPANEL_NODE_NOW=str(tick), MTPANEL_NODE_API_URL=api.url
            )
            assert result.returncode == 0, result.stderr
            posted = api.disabled_names[before:]
            if tick < CUT_EPOCH:
                assert posted == [], f"cut too early at {tick - CUT_EPOCH:+d} s"
            elif cut_at is None:
                assert posted == ["alice"]
                cut_at = tick
            else:
                assert posted == []  # alice is enabled=false now: the sweep leaves her alone
    assert cut_at is not None
    assert cut_at - CUT_EPOCH == 5  # 23:59:05 MSK
    assert cut_at - CUT_EPOCH <= BUDGET_SECONDS
    assert api.disabled_names == ["alice"]  # bob (next day) was never touched


def test_a_renewal_before_the_tick_prevents_the_cut(rig: NodeRig) -> None:
    write_root_config(rig)
    path = write_access(rig, {"alice": stamp(CUT_EPOCH)})
    with FakeTelemtApi(access_path=path) as api:
        # 23:58:30 MSK: the panel renews alice (telemt rewrites access.toml with a later expiry)
        write_access(rig, {"alice": stamp(CUT_EPOCH + 30 * 86400)})
        for tick in timer_ticks(CUT_EPOCH - 60, 4):
            rig.run("expire-sweep", MTPANEL_NODE_NOW=str(tick), MTPANEL_NODE_API_URL=api.url)
    assert api.requests == []


def test_a_renewal_after_the_cut_is_the_panels_business_the_sweep_does_not_undo_it(
    rig: NodeRig,
) -> None:
    """After the cut the user is enabled=false; a renewal re-enables via the panel/API, not here."""
    write_root_config(rig)
    path = write_access(rig, {"alice": stamp(CUT_EPOCH)})
    with FakeTelemtApi(access_path=path) as api:
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(CUT_EPOCH + 5), MTPANEL_NODE_API_URL=api.url)
        assert api.disabled_names == ["alice"]
        # renew: later expiry AND enabled again (telemt: PATCH expiration + /enable)
        write_access(rig, {"alice": stamp(CUT_EPOCH + 30 * 86400)}, enabled={})
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(CUT_EPOCH + 65), MTPANEL_NODE_API_URL=api.url)
    assert api.disabled_names == ["alice"]  # still exactly one disable: no flapping


def test_a_node_that_was_down_for_30_minutes_cuts_at_its_first_tick(rig: NodeRig) -> None:
    """Persistent=false: missed ticks are not replayed, the first live tick catches up."""
    write_root_config(rig)
    path = write_access(rig, {"a": stamp(CUT_EPOCH), "b": stamp(CUT_EPOCH + 600)})
    with FakeTelemtApi(access_path=path) as api:
        rig.run(
            "expire-sweep",
            MTPANEL_NODE_NOW=str(CUT_EPOCH + 30 * 60 + 5),
            MTPANEL_NODE_API_URL=api.url,
        )
    assert sorted(api.disabled_names) == ["a", "b"]


helper = load_helper()


def sweep_in_process(rig: NodeRig, api: FakeTelemtApi, now: int) -> list[str]:
    env = rig.env(MTPANEL_NODE_NOW=str(now), MTPANEL_NODE_API_URL=api.url)
    before = len(api.requests)
    code = helper.main(["expire-sweep"], env, io.BytesIO(b""), io.StringIO(), io.StringIO())
    assert code == 0
    return api.disabled_names[before:]


@settings(
    derandomize=True,
    max_examples=200,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
@given(
    expiry_offset=st.integers(min_value=-86_400, max_value=86_400),
    extra_users=st.lists(st.integers(min_value=-600, max_value=600), max_size=3),
)
def test_every_expiry_is_cut_by_the_first_tick_at_or_after_it_within_65_seconds(
    rig: NodeRig, expiry_offset: int, extra_users: list[int]
) -> None:
    expiry = CUT_EPOCH + expiry_offset
    exps = {
        "alice": stamp(expiry),
        **{f"x{i}": stamp(expiry + d) for i, d in enumerate(extra_users)},
    }
    write_root_config(rig, auth_header="Bearer fake")
    path = write_access(rig, exps)
    first_tick = timer_ticks(expiry - 130, 1)[0]
    ticks = timer_ticks(first_tick, 5)
    with FakeTelemtApi(access_path=path, required_header="Bearer fake") as api:
        cut_at: int | None = None
        for tick in ticks:
            posted = sweep_in_process(rig, api, tick)
            if tick < expiry:
                assert "alice" not in posted
            elif cut_at is None:
                assert "alice" in posted, (expiry, tick)
                cut_at = tick
            else:
                assert "alice" not in posted
    assert cut_at is not None
    assert 0 <= cut_at - expiry < 60  # one timer period at most ...
    assert cut_at - expiry <= BUDGET_SECONDS  # ... which is inside the 65 s budget of the design
    for name, d in zip((f"x{i}" for i in range(len(extra_users))), extra_users, strict=True):
        assert (name in api.disabled_names) == (expiry + d <= ticks[-1])


def test_the_worst_case_phase_is_just_after_a_tick(rig: NodeRig) -> None:
    """An expiry one second after a tick waits the longest: 59 s, still inside 65 s."""
    expiry = CUT_EPOCH + 1 + 60 * 3  # CUT is at :00, ticks at :05, so :06 is just after one
    expiry = CUT_EPOCH + 6
    write_root_config(rig)
    path = write_access(rig, {"a": stamp(expiry)})
    with FakeTelemtApi(access_path=path) as api:
        assert sweep_in_process(rig, api, CUT_EPOCH + 5) == []  # the tick before: not yet
        assert sweep_in_process(rig, api, CUT_EPOCH + 65) == ["a"]  # the next tick: 59 s late
    assert (CUT_EPOCH + 65) - expiry == 59 <= BUDGET_SECONDS


def test_msk_midnight_neighbourhood_has_no_dst_surprise() -> None:
    """Moscow has had no DST since 2014: 23:59 MSK is 20:59Z all year (the stored form)."""
    for month in range(1, 13):
        local = datetime(2027, month, 15, 23, 59, tzinfo=MSK)
        assert local.astimezone(UTC).strftime("%H:%M") == "20:59"
    assert timedelta(seconds=BUDGET_SECONDS) >= timedelta(seconds=60 + 5)
