"""``domain.entry_points``: validation, uniqueness, retirement, ordering, link preview."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import EntryPoint
from mtpanel.domain import entry_points as eps
from mtpanel.domain import users
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.links import build_links
from mtpanel.timeutil import FakeClock
from tests.unit.test_domain_support import (
    ACTOR,
    SECRET_A,
    START,
    audit_rows,
    make_clock,
    make_entry,
    make_node,
    make_plan,
    make_user,
)


@pytest.fixture
async def node_id(session: AsyncSession) -> int:
    return (await make_node(session)).id


async def create(session: AsyncSession, node_id: int, **overrides: object) -> EntryPoint:
    params: dict[str, object] = {
        "node_id": node_id,
        "kind": "direct",
        "label": "Основной",
        "host": "proxy.example.com",
        "tls_domain": "www.example.com",
    }
    params.update(overrides)
    return await eps.create_entry_point(session, actor=ACTOR, clock=make_clock(), **params)  # type: ignore[arg-type]


# --- create ---------------------------------------------------------------------------------


async def test_create_direct_entry_point(session: AsyncSession, node_id: int) -> None:
    clock = make_clock()
    entry = await eps.create_entry_point(
        session,
        actor=ACTOR,
        node_id=node_id,
        kind="direct",
        label="  Основной  ",
        host="Proxy.Example.COM",
        tls_domain="WWW.Example.com",
        port=8443,
        clock=clock,
    )
    assert entry.id is not None
    assert (entry.node_id, entry.kind, entry.label) == (node_id, "direct", "Основной")
    assert (entry.host, entry.port, entry.tls_domain) == (
        "proxy.example.com",
        8443,
        "www.example.com",
    )
    assert entry.mirror_source_ip is None
    assert (entry.in_links, entry.probe_enabled) == (True, True)
    assert entry.created_at == entry.updated_at == clock.now()
    assert entry.retired_at is None
    (row,) = await audit_rows(session, "entry_point.create")
    assert (row.actor, row.entity_type, row.entity_id) == (ACTOR, "entry_point", entry.id)
    assert json.loads(row.diff_json or "")["host"] == "proxy.example.com"


async def test_create_mirror_entry_point(session: AsyncSession, node_id: int) -> None:
    entry = await create(
        session, node_id, kind="mirror", host="mirror.example.net", mirror_source_ip="203.0.113.7"
    )
    assert (entry.kind, entry.mirror_source_ip) == ("mirror", "203.0.113.7")


async def test_create_flags_and_explicit_sort_order(session: AsyncSession, node_id: int) -> None:
    entry = await create(session, node_id, in_links=False, probe_enabled=False, sort_order=-7)
    assert (entry.in_links, entry.probe_enabled, entry.sort_order) == (False, False, -7)


async def test_sort_order_appends_after_the_last_live_entry_point(
    session: AsyncSession, node_id: int
) -> None:
    first = await create(session, node_id, host="a.example.com")
    second = await create(session, node_id, host="b.example.com")
    third = await create(session, node_id, host="c.example.com")
    assert [first.sort_order, second.sort_order, third.sort_order] == [10, 20, 30]
    await eps.retire_entry_point(session, third.id, actor=ACTOR)
    fourth = await create(session, node_id, host="d.example.com")
    assert fourth.sort_order == 30  # the retired one no longer counts


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("proxy.example.com", "proxy.example.com"),
        ("  PROXY.Example.COM  ", "proxy.example.com"),
        ("a-b.c-d.example", "a-b.c-d.example"),
        ("203.0.113.9", "203.0.113.9"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("2001:0DB8:0:0:0:0:0:1", "2001:db8::1"),
        ("::ffff:198.51.100.4", "198.51.100.4"),  # IPv4-mapped IPv6 becomes IPv4
        ("198.51.100.4", "198.51.100.4"),
        ("10.0.0.5", "10.0.0.5"),  # private is allowed: only unusable addresses are refused
        ("x" * 63 + ".example.com", "x" * 63 + ".example.com"),
    ],
)
async def test_host_normalisation(raw: str, expected: str) -> None:
    assert eps.normalize_host(raw) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "localhost",  # a single label
        "example",
        "exa mple.com",
        "-bad.example.com",
        "bad-.example.com",
        "under_score.example.com",
        "точка.рф",  # IDN must be given as punycode
        "example.com.",  # trailing dot
        "example..com",
        ".example.com",
        "x" * 64 + ".example.com",
        ("a" * 60 + ".") * 5 + "com",  # longer than 253
        "999.999.999.999",  # looks like an IP, is not one
        "1.2.3",
        "1.2.3.4.5",
        "http://example.com",
        "example.com:443",
        "example.com/path",
        "0.0.0.0",  # noqa: S104
        "127.0.0.1",
        "::1",
        "::",
        "224.0.0.1",
        "169.254.1.1",
        "fe80::1",
        "240.0.0.1",
        "fe80::1%eth0",
        None,
        443,
    ],
)
async def test_host_validation(bad: object) -> None:
    with pytest.raises(ValidationError) as err:
        eps.normalize_host(bad)
    assert err.value.field == "host"


@pytest.mark.parametrize("bad_port", [0, -1, 65536, 100000, "443", None, True, 443.0])
async def test_port_validation(session: AsyncSession, node_id: int, bad_port: object) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, node_id, port=bad_port)
    assert err.value.field == "port"


@pytest.mark.parametrize("good_port", [1, 443, 8443, 65535])
async def test_port_boundaries(session: AsyncSession, node_id: int, good_port: int) -> None:
    assert (await create(session, node_id, port=good_port)).port == good_port


@pytest.mark.parametrize(
    "bad", ["", "nodot", "bad domain.com", "1.2.3.4", "-x.example.com", None, "а.рф"]
)
async def test_tls_domain_must_be_a_hostname(
    session: AsyncSession, node_id: int, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, node_id, tls_domain=bad)
    assert err.value.field == "tls_domain"


@pytest.mark.parametrize("bad", ["", "   ", None, "x" * 65, "a\x00b", "a\nb"])
async def test_label_is_required_single_line_and_bounded(
    session: AsyncSession, node_id: int, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, node_id, label=bad)
    assert err.value.field == "label"


@pytest.mark.parametrize("bad", ["", "both", "Direct", None, "mirror "])
async def test_kind_must_be_direct_or_mirror(
    session: AsyncSession, node_id: int, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, node_id, kind=bad)
    assert err.value.field == "kind"


@pytest.mark.parametrize("bad", ["yes", 1, None])
async def test_flags_must_be_real_booleans(
    session: AsyncSession, node_id: int, bad: object
) -> None:
    for field in ("in_links", "probe_enabled"):
        with pytest.raises(ValidationError) as err:
            await create(session, node_id, **{field: bad})
        assert err.value.field == field


async def test_sort_order_is_bounded(session: AsyncSession, node_id: int) -> None:
    for bad in (10**7, -(10**7), True, "1", 1.5):
        with pytest.raises(ValidationError) as err:
            await create(session, node_id, sort_order=bad)
        assert err.value.field == "sort_order"


# --- the mirror / direct pairing and mirror_source_ip -----------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("  203.0.113.7  ", "203.0.113.7"),
        ("::ffff:203.0.113.7", "203.0.113.7"),
        ("::FFFF:CB00:7107", "203.0.113.7"),  # the hex form of the same mapped address
        ("2001:db8::7", "2001:db8::7"),
        ("2001:0db8:0000:0000:0000:0000:0000:0007", "2001:db8::7"),
        ("10.1.2.3", "10.1.2.3"),
    ],
)
async def test_mirror_source_ip_normalisation(raw: str, expected: str) -> None:
    assert eps.normalize_mirror_source_ip(raw) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "  ",
        "mirror.example.com",
        "not-an-ip",
        "1.2.3",
        "999.1.1.1",
        "0.0.0.0",  # noqa: S104
        "127.0.0.1",
        "::",
        "::1",
        "224.1.1.1",
        "fe80::1",
        "203.0.113.7/24",
        None,
        7,
    ],
)
async def test_mirror_source_ip_must_be_a_usable_ip(bad: object) -> None:
    with pytest.raises(ValidationError) as err:
        eps.normalize_mirror_source_ip(bad)
    assert err.value.field == "mirror_source_ip"


async def test_a_mirror_needs_its_source_ip(session: AsyncSession, node_id: int) -> None:
    for missing in (None, "", "  "):
        with pytest.raises(ValidationError) as err:
            await create(session, node_id, kind="mirror", mirror_source_ip=missing)
        assert err.value.field == "mirror_source_ip"


async def test_a_direct_entry_point_cannot_have_a_source_ip(
    session: AsyncSession, node_id: int
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, node_id, kind="direct", mirror_source_ip="203.0.113.7")
    assert err.value.field == "mirror_source_ip"
    assert (
        await create(session, node_id, kind="direct", mirror_source_ip="")
    ).mirror_source_ip is None


async def test_the_stored_mirror_ip_is_normalised(session: AsyncSession, node_id: int) -> None:
    entry = await create(
        session, node_id, kind="mirror", host="m.example.net", mirror_source_ip="::ffff:203.0.113.7"
    )
    stored = (
        await session.execute(
            text("SELECT mirror_source_ip FROM entry_points WHERE id = :i"), {"i": entry.id}
        )
    ).scalar_one()
    assert stored == "203.0.113.7"


# --- the node -------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [424242, 0, -1, None, True, "1"])
async def test_the_node_must_exist(session: AsyncSession, bad: object) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, bad)  # type: ignore[arg-type]
    assert err.value.field == "node_id"
    assert (await session.scalar(select(func.count(EntryPoint.id)))) == 0


async def test_a_removed_node_cannot_get_entry_points(session: AsyncSession, node_id: int) -> None:
    await session.execute(text("UPDATE nodes SET status='removed' WHERE id=:i"), {"i": node_id})
    with pytest.raises(ValidationError) as err:
        await create(session, node_id)
    assert err.value.field == "node_id"


# --- uniqueness of (host, port) ---------------------------------------------------------------


async def test_host_and_port_are_unique_among_live_entry_points(
    session: AsyncSession, node_id: int
) -> None:
    await create(session, node_id, host="a.example.com", port=443)
    with pytest.raises(Conflict) as err:
        await create(session, node_id, host="a.example.com", port=443, label="Копия")
    assert err.value.field == "host"
    with pytest.raises(Conflict):
        await create(session, node_id, host="A.EXAMPLE.COM", port=443, label="Регистр")
    await create(session, node_id, host="a.example.com", port=8443, label="Другой порт")
    await create(session, node_id, host="b.example.com", port=443, label="Другой хост")
    assert (await session.scalar(select(func.count(EntryPoint.id)))) == 3


@pytest.mark.parametrize(
    ("host", "port", "tls_domain", "allowed"),
    [
        ("a.example.com", 443, "www.example.com", False),  # the same triple
        ("A.EXAMPLE.COM", 443, "www.example.com", False),  # host case
        ("a.example.com", 443, "WWW.Example.COM", False),  # domain case
        ("a.example.com", 443, "other.example.com", True),  # one front, another FakeTLS name
        ("a.example.com", 8443, "www.example.com", True),  # another port
        ("b.example.com", 443, "www.example.com", True),  # another host
    ],
)
async def test_uniqueness_matrix_of_host_port_and_tls_domain(
    session: AsyncSession, node_id: int, host: str, port: int, tls_domain: str, allowed: bool
) -> None:
    await create(session, node_id, host="a.example.com", port=443, tls_domain="www.example.com")
    if allowed:
        entry = await create(
            session, node_id, host=host, port=port, tls_domain=tls_domain, label="Вторая"
        )
        assert entry.id is not None
        return
    with pytest.raises(Conflict) as err:
        await create(session, node_id, host=host, port=port, tls_domain=tls_domain, label="Вторая")
    assert err.value.field == "host"
    assert "a.example.com:443" in str(err.value)
    assert "www.example.com" in str(err.value)
    assert (await session.scalar(select(func.count(EntryPoint.id)))) == 1


async def test_a_direct_entry_point_and_a_mirror_may_share_host_and_port(
    session: AsyncSession, node_id: int
) -> None:
    await create(session, node_id, host="front.example.com", tls_domain="one.example.com")
    mirror = await create(
        session,
        node_id,
        kind="mirror",
        label="Зеркало",
        host="front.example.com",
        tls_domain="two.example.com",
        mirror_source_ip="198.51.100.9",
    )
    assert (mirror.host, mirror.port, mirror.tls_domain) == (
        "front.example.com",
        443,
        "two.example.com",
    )


async def test_the_domain_of_a_retired_entry_point_does_not_count(
    session: AsyncSession, node_id: int
) -> None:
    old = await create(session, node_id, host="a.example.com", tls_domain="x.example.com")
    await eps.retire_entry_point(session, old.id, actor=ACTOR)
    await create(session, node_id, host="a.example.com", tls_domain="x.example.com", label="Н")
    with pytest.raises(Conflict):
        await create(session, node_id, host="a.example.com", tls_domain="X.example.com", label="К")


async def test_update_checks_the_triple_when_the_domain_changes(
    session: AsyncSession, node_id: int
) -> None:
    await create(session, node_id, host="a.example.com", tls_domain="one.example.com")
    second = await create(
        session, node_id, host="a.example.com", tls_domain="two.example.com", label="Вторая"
    )
    with pytest.raises(Conflict) as err:
        await eps.update_entry_point(session, second.id, actor=ACTOR, tls_domain="ONE.example.com")
    assert err.value.field == "host"
    changed = await eps.update_entry_point(
        session, second.id, actor=ACTOR, tls_domain="three.example.com"
    )
    assert changed.tls_domain == "three.example.com"
    # moving the host onto an address whose triple is taken is refused as before
    third = await create(session, node_id, host="b.example.com", tls_domain="one.example.com")
    with pytest.raises(Conflict):
        await eps.update_entry_point(session, third.id, actor=ACTOR, host="a.example.com")


async def test_ip_hosts_are_compared_after_normalisation(
    session: AsyncSession, node_id: int
) -> None:
    await create(session, node_id, host="198.51.100.4")
    with pytest.raises(Conflict):
        await create(session, node_id, host="::ffff:198.51.100.4", label="mapped")


async def test_uniqueness_spans_nodes(session: AsyncSession, node_id: int) -> None:
    other = await make_node(session, name="node-b", awg_ip="10.66.0.12")
    await create(session, node_id, host="a.example.com")
    with pytest.raises(Conflict):
        await create(session, other.id, host="a.example.com", label="На другой ноде")


async def test_a_retired_address_can_be_used_again(session: AsyncSession, node_id: int) -> None:
    old = await create(session, node_id, host="a.example.com")
    await eps.retire_entry_point(session, old.id, actor=ACTOR)
    fresh = await create(session, node_id, host="a.example.com", label="Новая")
    assert fresh.id != old.id
    rows = await eps.list_entry_points(session, include_retired=True)
    assert {row.id for row in rows} == {old.id, fresh.id}


async def test_the_unique_index_race_is_a_conflict_and_the_session_survives(
    session: AsyncSession, node_id: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    await create(session, node_id, host="a.example.com")

    async def no_precheck(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(eps, "_ensure_address_free", no_precheck)
    with pytest.raises(Conflict) as err:
        await create(session, node_id, host="a.example.com", label="Гонка")
    assert err.value.field == "host"
    other = await create(session, node_id, host="b.example.com")  # the transaction is still usable
    assert other.host == "b.example.com"
    assert (await session.scalar(select(func.count(EntryPoint.id)))) == 2


# --- get / list -------------------------------------------------------------------------------


async def test_get_entry_point(session: AsyncSession, node_id: int) -> None:
    entry = await create(session, node_id)
    assert (await eps.get_entry_point(session, entry.id)).host == "proxy.example.com"
    with pytest.raises(NotFound):
        await eps.get_entry_point(session, 424242)
    await eps.retire_entry_point(session, entry.id, actor=ACTOR)
    assert (await eps.get_entry_point(session, entry.id)).retired_at is not None


async def test_list_entry_points_filters_orders_and_names_the_node(session: AsyncSession) -> None:
    node_a = await make_node(session, name="alpha", awg_ip="10.66.0.11")
    node_b = await make_node(session, name="beta", awg_ip="10.66.0.12")
    first = await create(session, node_a.id, host="a.example.com", label="A")
    second = await create(session, node_b.id, host="b.example.com", label="B")
    third = await create(session, node_a.id, host="c.example.com", label="C", sort_order=5)
    retired = await create(session, node_b.id, host="d.example.com", label="D")
    await eps.retire_entry_point(session, retired.id, actor=ACTOR)

    rows = await eps.list_entry_points(session)
    assert [row.label for row in rows] == ["C", "A", "B"]  # sort_order 5, 10, 20
    assert [row.node_name for row in rows] == ["alpha", "alpha", "beta"]
    assert (rows[0].id, rows[1].id, rows[2].id) == (third.id, first.id, second.id)
    assert [row.label for row in await eps.list_entry_points(session, node_id=node_b.id)] == ["B"]
    assert [row.label for row in await eps.list_entry_points(session, include_retired=True)][
        -1
    ] == "D"
    everything = await eps.list_entry_points(session, node_id=node_b.id, include_retired=True)
    assert [row.label for row in everything] == ["B", "D"]
    assert everything[1].retired_at is not None
    assert await eps.list_entry_points(session, node_id=424242) == []


# --- update ---------------------------------------------------------------------------------


async def test_update_changes_fields_and_audits_the_diff(
    session: AsyncSession, node_id: int
) -> None:
    entry = await create(session, node_id)
    later = FakeClock(START.timestamp() + 30)
    result = await eps.update_entry_point(
        session,
        entry.id,
        actor=ACTOR,
        label="Новое",
        host="NEW.example.com",
        port=444,
        tls_domain="cdn.example.org",
        in_links=False,
        probe_enabled=False,
        sort_order=99,
        clock=later,
    )
    assert (result.label, result.host, result.port) == ("Новое", "new.example.com", 444)
    assert (result.tls_domain, result.in_links, result.probe_enabled, result.sort_order) == (
        "cdn.example.org",
        False,
        False,
        99,
    )
    assert result.updated_at == later.now()
    (row,) = await audit_rows(session, "entry_point.update")
    diff = json.loads(row.diff_json or "")
    assert diff["host"] == {"from": "proxy.example.com", "to": "new.example.com"}
    assert set(diff) == {
        "label",
        "host",
        "port",
        "tls_domain",
        "in_links",
        "probe_enabled",
        "sort_order",
    }


async def test_update_no_op_writes_nothing(session: AsyncSession, node_id: int) -> None:
    entry = await create(session, node_id)
    stamp = entry.updated_at
    result = await eps.update_entry_point(
        session,
        entry.id,
        actor=ACTOR,
        host="PROXY.example.com",
        label=entry.label,
        clock=FakeClock(START.timestamp() + 999),
    )
    assert result.updated_at == stamp
    assert await audit_rows(session, "entry_point.update") == []


async def test_update_does_not_bump_any_user_rev(session: AsyncSession, node_id: int) -> None:
    plan = await make_plan(session)
    user = await make_user(session, plan, "alice")
    entry = await create(session, node_id)
    await eps.update_entry_point(session, entry.id, actor=ACTOR, host="other.example.com")
    await eps.retire_entry_point(session, entry.id, actor=ACTOR)
    assert (await users.get_user(session, user.id)).rev == 1


async def test_update_can_move_an_entry_point_to_another_node(
    session: AsyncSession, node_id: int
) -> None:
    other = await make_node(session, name="node-b", awg_ip="10.66.0.12")
    entry = await create(session, node_id)
    assert (
        await eps.update_entry_point(session, entry.id, actor=ACTOR, node_id=other.id)
    ).node_id == other.id
    with pytest.raises(ValidationError) as err:
        await eps.update_entry_point(session, entry.id, actor=ACTOR, node_id=424242)
    assert err.value.field == "node_id"


async def test_update_host_collision_with_another_entry_point(
    session: AsyncSession, node_id: int
) -> None:
    await create(session, node_id, host="a.example.com")
    second = await create(session, node_id, host="b.example.com")
    with pytest.raises(Conflict):
        await eps.update_entry_point(session, second.id, actor=ACTOR, host="a.example.com")
    # same host, other port is fine; and an entry point never collides with itself
    await eps.update_entry_point(session, second.id, actor=ACTOR, host="a.example.com", port=8443)
    await eps.update_entry_point(session, second.id, actor=ACTOR, port=8443, label="Переименован")
    third = await create(session, node_id, host="c.example.com", port=8443)
    with pytest.raises(Conflict):
        await eps.update_entry_point(session, third.id, actor=ACTOR, host="a.example.com")


async def test_update_unique_index_race(
    session: AsyncSession, node_id: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    await create(session, node_id, host="a.example.com")
    second = await create(session, node_id, host="b.example.com")

    async def no_precheck(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(eps, "_ensure_address_free", no_precheck)
    with pytest.raises(Conflict):
        await eps.update_entry_point(session, second.id, actor=ACTOR, host="a.example.com")
    # the failed change was rolled back with its SAVEPOINT and the transaction is usable
    assert [row.host for row in await eps.list_entry_points(session)] == [
        "a.example.com",
        "b.example.com",
    ]
    assert await audit_rows(session, "entry_point.update") == []
    renamed = await eps.update_entry_point(session, second.id, actor=ACTOR, label="Ещё")
    assert renamed.label == "Ещё"


async def test_switching_kind_needs_the_matching_source_ip(
    session: AsyncSession, node_id: int
) -> None:
    entry = await create(session, node_id)
    with pytest.raises(ValidationError) as err:
        await eps.update_entry_point(session, entry.id, actor=ACTOR, kind="mirror")
    assert err.value.field == "mirror_source_ip"
    mirror = await eps.update_entry_point(
        session, entry.id, actor=ACTOR, kind="mirror", mirror_source_ip="::ffff:192.0.2.9"
    )
    assert (mirror.kind, mirror.mirror_source_ip) == ("mirror", "192.0.2.9")
    with pytest.raises(ValidationError):
        await eps.update_entry_point(session, entry.id, actor=ACTOR, kind="direct")
    with pytest.raises(ValidationError):
        await eps.update_entry_point(session, entry.id, actor=ACTOR, mirror_source_ip=None)
    direct = await eps.update_entry_point(
        session, entry.id, actor=ACTOR, kind="direct", mirror_source_ip=None
    )
    assert (direct.kind, direct.mirror_source_ip) == ("direct", None)


async def test_update_validates_only_the_given_fields(session: AsyncSession, node_id: int) -> None:
    entry = await create(session, node_id)
    # a legacy row with an unusual host can still be edited elsewhere
    await session.execute(
        text("UPDATE entry_points SET host = 'LegacyHost' WHERE id = :i"), {"i": entry.id}
    )
    await session.refresh(entry)
    result = await eps.update_entry_point(session, entry.id, actor=ACTOR, label="Новое")
    assert (result.label, result.host) == ("Новое", "LegacyHost")


@pytest.mark.parametrize(
    ("fields", "field"),
    [
        ({"host": "bad host"}, "host"),
        ({"port": 0}, "port"),
        ({"tls_domain": "nodot"}, "tls_domain"),
        ({"label": ""}, "label"),
        ({"kind": "other"}, "kind"),
        ({"sort_order": "x"}, "sort_order"),
        ({"in_links": 1}, "in_links"),
        ({"id": 5}, "id"),
        ({"created_at": 5}, "created_at"),
        ({"retired_at": 5}, "retired_at"),
        ({"nonsense": 1}, "nonsense"),
    ],
)
async def test_update_validation(
    session: AsyncSession, node_id: int, fields: dict[str, object], field: str
) -> None:
    entry = await create(session, node_id)
    with pytest.raises(ValidationError) as err:
        await eps.update_entry_point(session, entry.id, actor=ACTOR, **fields)
    assert err.value.field == field
    assert await audit_rows(session, "entry_point.update") == []


async def test_a_retired_entry_point_cannot_be_updated_or_retired_again(
    session: AsyncSession, node_id: int
) -> None:
    entry = await create(session, node_id)
    await eps.retire_entry_point(session, entry.id, actor=ACTOR)
    with pytest.raises(Conflict, match="выведена"):
        await eps.update_entry_point(session, entry.id, actor=ACTOR, label="x")
    with pytest.raises(Conflict, match="выведена"):
        await eps.retire_entry_point(session, entry.id, actor=ACTOR)
    with pytest.raises(NotFound):
        await eps.update_entry_point(session, 424242, actor=ACTOR, label="x")
    with pytest.raises(NotFound):
        await eps.retire_entry_point(session, 424242, actor=ACTOR)


# --- retire ---------------------------------------------------------------------------------


async def test_retire_marks_the_row_and_keeps_it(session: AsyncSession, node_id: int) -> None:
    entry = await create(session, node_id)
    later = FakeClock(START.timestamp() + 10)
    result = await eps.retire_entry_point(session, entry.id, actor=ACTOR, clock=later)
    assert result.retired_at == later.now() == result.updated_at
    assert (await session.scalar(select(func.count(EntryPoint.id)))) == 1
    assert await eps.list_entry_points(session) == []
    (row,) = await audit_rows(session, "entry_point.retire")
    assert row.entity_id == entry.id


# --- reorder --------------------------------------------------------------------------------


async def test_reorder_sets_a_new_sequence(session: AsyncSession, node_id: int) -> None:
    a = await create(session, node_id, host="a.example.com", label="A")
    b = await create(session, node_id, host="b.example.com", label="B")
    c = await create(session, node_id, host="c.example.com", label="C")
    rows = await eps.reorder_entry_points(session, actor=ACTOR, ordered_ids=[c.id, a.id, b.id])
    assert [row.label for row in rows] == ["C", "A", "B"]
    assert [row.sort_order for row in rows] == [10, 20, 30]
    (audit,) = await audit_rows(session, "entry_point.reorder")
    diff = json.loads(audit.diff_json or "")
    assert diff["order"] == [c.id, a.id, b.id]
    assert set(diff["moved"]) == {str(c.id), str(a.id), str(b.id)}


async def test_reorder_to_the_same_order_writes_nothing(
    session: AsyncSession, node_id: int
) -> None:
    a = await create(session, node_id, host="a.example.com")
    b = await create(session, node_id, host="b.example.com")
    stamp = a.updated_at
    await eps.reorder_entry_points(
        session, actor=ACTOR, ordered_ids=[a.id, b.id], clock=FakeClock(START.timestamp() + 99)
    )
    assert a.updated_at == stamp
    assert await audit_rows(session, "entry_point.reorder") == []


async def test_reorder_renumbers_odd_sort_orders(session: AsyncSession, node_id: int) -> None:
    a = await create(session, node_id, host="a.example.com", sort_order=3)
    b = await create(session, node_id, host="b.example.com", sort_order=3)  # a tie
    rows = await eps.reorder_entry_points(session, actor=ACTOR, ordered_ids=[b.id, a.id])
    assert [(row.id, row.sort_order) for row in rows] == [(b.id, 10), (a.id, 20)]


@pytest.mark.parametrize(
    "variant", ["missing", "extra", "duplicate", "unknown", "retired", "empty"]
)
async def test_reorder_refuses_a_list_that_is_not_exactly_the_live_set(
    session: AsyncSession, node_id: int, variant: str
) -> None:
    a = await create(session, node_id, host="a.example.com")
    b = await create(session, node_id, host="b.example.com")
    gone = await create(session, node_id, host="g.example.com")
    await eps.retire_entry_point(session, gone.id, actor=ACTOR)
    ordered = {
        "missing": [a.id],
        "extra": [a.id, b.id, 424242],
        "duplicate": [a.id, a.id, b.id],
        "unknown": [a.id, 424242],
        "retired": [a.id, b.id, gone.id],
        "empty": [],
    }[variant]
    with pytest.raises(ValidationError) as err:
        await eps.reorder_entry_points(session, actor=ACTOR, ordered_ids=ordered)
    assert err.value.field == "ordered_ids"
    assert [row.id for row in await eps.list_entry_points(session)] == [a.id, b.id]
    assert await audit_rows(session, "entry_point.reorder") == []


async def test_reorder_with_nothing_to_order_is_fine(session: AsyncSession) -> None:
    assert await eps.reorder_entry_points(session, actor=ACTOR, ordered_ids=[]) == []


# --- link helpers ---------------------------------------------------------------------------


async def test_link_entry_points_are_the_live_in_links_ones_in_order(
    session: AsyncSession, node_id: int
) -> None:
    await create(session, node_id, host="a.example.com", label="A", sort_order=2)
    await create(session, node_id, host="b.example.com", label="B", sort_order=1)
    await create(session, node_id, host="c.example.com", label="C", in_links=False)
    gone = await create(session, node_id, host="d.example.com", label="D")
    await eps.retire_entry_point(session, gone.id, actor=ACTOR)
    assert [e.label for e in await eps.list_link_entry_points(session)] == ["B", "A"]


async def test_preview_links_use_a_sample_secret_and_match_build_links(
    session: AsyncSession, node_id: int
) -> None:
    first = await create(session, node_id, host="a.example.com", label="A")
    await create(
        session, node_id, host="b.example.com", label="B", tls_domain="cdn.example.org", port=8443
    )
    preview = await eps.preview_links(session)
    assert [link.label for link in preview] == ["A", "B"]
    assert preview[0].url == (
        f"tg://proxy?server=a.example.com&port=443&secret=ee{eps.SAMPLE_SECRET}"
        + b"www.example.com".hex()
    )
    assert preview[1].port == 8443
    assert preview[1].tls_domain == "cdn.example.org"
    assert preview == build_links(eps.SAMPLE_SECRET, await eps.list_link_entry_points(session))
    # with a real secret (the caller's decision) the same entry points are used
    custom = await eps.preview_links(session, secret=SECRET_A)
    assert f"secret=ee{SECRET_A}" in custom[0].url
    assert first.id is not None


async def test_preview_links_without_entry_points(session: AsyncSession) -> None:
    assert await eps.preview_links(session) == []


async def test_helper_factory_round_trip(session: AsyncSession, node_id: int) -> None:
    entry = await make_entry(session, node_id)
    assert entry.host == "proxy.example.com"
