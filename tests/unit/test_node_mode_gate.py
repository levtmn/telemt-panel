# ruff: noqa: PT018  (compound asserts keep the failing operand readable; divider lines)
"""``gate_for_node``: the observe -> managed gate, truth tables (design 5.5.4)."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.domain import restore
from mtpanel.domain.errors import NotFound
from mtpanel.domain.node_mode import (
    STALE_AFTER_S,
    GateReport,
    gate_for_node,
    ids_digest,
)
from mtpanel.domain.sync_queue import GLOBAL_PAUSE_KEY
from tests.unit.test_node_mode_support import (
    NOW,
    mk_node,
    mk_state,
    mk_user,
    put_setting,
    put_summary,
    standard_node,
)


def kinds(items: object) -> list[tuple[str, str]]:
    return [(i.kind, i.username) for i in items]  # type: ignore[attr-defined]


async def gate(session: AsyncSession, node_id: int, now: int = NOW) -> GateReport:
    return await gate_for_node(session, node_id, now)


async def test_clean_node_with_probe_is_ready(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    report = await gate(session, node.id)
    assert report.ready
    assert report.blockers == ()
    assert report.expected == () and report.unexpected == ()
    assert report.expected_count == 0
    assert report.unexpected_total == 0
    assert report.age_s == 0


async def test_missing_probe_row_is_a_virtual_probe_create(session: AsyncSession) -> None:
    node, _ = await standard_node(session)
    report = await gate(session, node.id)
    assert report.ready
    assert kinds(report.expected) == [("probe_create", "_probe")]
    assert report.expected_ids == frozenset({"probe_create:_probe"})
    assert report.expected_count == 1


async def test_probe_row_absent_on_node_is_probe_create(session: AsyncSession) -> None:
    node, _ = await standard_node(session)
    probe = await mk_user(session, "_probe", is_system=True)
    await mk_state(session, node, probe, obs="absent")
    report = await gate(session, node.id)
    assert kinds(report.expected) == [("probe_create", "_probe")]


@pytest.mark.parametrize(
    ("obs", "kind", "expected"),
    [
        ("enabled_but_expired", "expire_disable", True),
        ("limited", "limits_clear", True),
        ("absent", "missing_user", False),
        ("bad_secret", "secret_mismatch", False),
        ("bad_expiry", "expiry_mismatch", False),
    ],
)
async def test_class_table(session: AsyncSession, obs: str, kind: str, expected: bool) -> None:
    node, _ = await standard_node(session, with_probe=True)
    expired = obs == "enabled_but_expired"
    user = await mk_user(session, "target", expires_at=NOW - 3600 if expired else NOW + 86_400)
    await mk_state(session, node, user, obs=obs)
    report = await gate(session, node.id)
    pool = report.expected if expected else report.unexpected
    assert ("target" in {i.username for i in pool}) and kind in {i.kind for i in pool}
    assert report.ready is expected


async def test_enabled_mismatch_is_unexpected(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    user = await mk_user(session, "target", expires_at=NOW + 86_400)
    await mk_state(session, node, user, obs="disabled")
    report = await gate(session, node.id)
    assert kinds(report.unexpected) == [("enabled_mismatch", "target")]
    assert report.blockers == ("unexpected",)
    assert not report.ready


async def test_expired_and_limited_is_one_mutation(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    user = await mk_user(session, "both", expires_at=NOW - 10)
    await mk_state(session, node, user, obs="enabled_but_expired", obs_limits_hash="cd" * 32)
    report = await gate(session, node.id)
    assert {i.kind for i in report.expected} == {"expire_disable", "limits_clear"}
    assert len(report.expected) == 2
    assert report.expected_count == 1


async def test_unknown_users_from_the_summary_block(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    await put_summary(session, node, unknown=("stranger", "other"))
    report = await gate(session, node.id)
    assert sorted(i.username for i in report.unexpected) == ["other", "stranger"]
    assert {i.detail for i in report.unexpected} == {"not_in_panel"}
    assert report.blockers == ("unexpected",)
    assert report.unlisted_unknown == 0


async def test_unlisted_unknown_users_block_too(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    await put_summary(session, node, unknown=("stranger",), unknown_total=25)
    report = await gate(session, node.id)
    assert report.unlisted_unknown == 24
    assert report.unexpected_total == 25
    assert not report.ready


async def test_sample_that_is_a_panel_user_is_not_counted_twice(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    await put_summary(session, node, unknown=("user0",), unknown_total=1)
    report = await gate(session, node.id)
    # the summary is older than the panel: user0 is a panel user (accepted since), the one
    # unknown the summary counted is not named any more, so it stays an unlisted blocker
    assert report.unlisted_unknown == 1
    assert all(i.username != "user0" for i in report.unexpected)


async def test_tombstone_still_on_the_node_is_unknown(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    gone = await mk_user(session, "gone", status="deleted")
    await mk_state(session, node, gone)  # obs says present
    report = await gate(session, node.id)
    assert kinds(report.unexpected) == [("unknown_user", "gone")]
    assert report.unexpected[0].detail == "deleted_in_panel"


async def test_tombstone_gone_from_the_node_is_fine(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    gone = await mk_user(session, "gone", status="deleted")
    await mk_state(session, node, gone, obs="absent")
    report = await gate(session, node.id)
    assert report.ready


async def test_tombstone_without_a_state_row_is_fine(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    await mk_user(session, "gone", status="deleted")
    assert (await gate(session, node.id)).ready


@pytest.mark.parametrize(
    ("age", "ready"),
    [(0, True), (STALE_AFTER_S - 1, True), (STALE_AFTER_S, True), (STALE_AFTER_S + 1, False)],
)
async def test_staleness_boundary(session: AsyncSession, age: int, ready: bool) -> None:
    node, _ = await standard_node(session, with_probe=True)
    report = await gate(session, node.id, NOW + age)
    assert report.ready is ready
    assert report.age_s == age
    assert ("stale_observation" in report.blockers) is (not ready)


async def test_no_summary_means_no_observation(session: AsyncSession) -> None:
    node = await mk_node(session)
    report = await gate(session, node.id)
    assert "no_observation" in report.blockers
    assert report.observed_at is None and report.age_s is None


async def test_unknown_observation_row_is_incomplete(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    user = await mk_user(session, "fresh")
    await mk_state(session, node, user, obs="unknown")
    report = await gate(session, node.id)
    assert report.blockers == ("incomplete_observation",)


async def test_user_without_state_row_is_incomplete(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    await mk_user(session, "norow")
    assert "incomplete_observation" in (await gate(session, node.id)).blockers


@pytest.mark.parametrize(
    ("node_kw", "blocker"),
    [
        ({"status": "paused"}, "not_active"),
        ({"status": "error"}, "not_active"),
        ({"status": "new"}, "not_active"),
        ({"sync_paused": True, "sync_paused_reason": "mass_delete"}, "node_paused"),
        ({"mode": "managed"}, "already_managed"),
    ],
)
async def test_node_blockers(
    session: AsyncSession, node_kw: dict[str, object], blocker: str
) -> None:
    node, _ = await standard_node(session, with_probe=True, **node_kw)
    assert blocker in (await gate(session, node.id)).blockers


async def test_safe_mode_blocks(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    await restore.enter_safe_mode(session, actor="cli", source="test", backup_taken_at=NOW, now=NOW)
    assert (await gate(session, node.id)).blockers == ("safe_mode",)


async def test_global_pause_blocks(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    await put_setting(session, GLOBAL_PAUSE_KEY, True)
    assert (await gate(session, node.id)).blockers == ("global_pause",)


async def test_unknown_node_is_not_found(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await gate(session, 12345)
    with pytest.raises(NotFound):
        await gate(session, 2**70)


async def test_other_nodes_do_not_leak_into_the_report(session: AsyncSession) -> None:
    node, users = await standard_node(session, with_probe=True)
    other = await mk_node(session, "beta")
    for user in users:
        await mk_state(session, other, user, obs="absent")
    assert (await gate(session, node.id)).ready


async def test_expected_order_and_digest_are_stable(session: AsyncSession) -> None:
    node, _ = await standard_node(session)
    for name, obs in (("zed", "limited"), ("amy", "limited")):
        user = await mk_user(session, name)
        await mk_state(session, node, user, obs=obs)
    a = await gate(session, node.id)
    b = await gate(session, node.id)
    assert [i.id for i in a.expected] == [
        "probe_create:_probe",
        "limits_clear:amy",
        "limits_clear:zed",
    ]
    assert a.digest == b.digest == ids_digest(a.expected_ids)
    assert ids_digest(["a:b", "c:d"]) == ids_digest(["c:d", "a:b", "a:b"])
    assert ids_digest(["a:b"]) != ids_digest(["a:c"])
