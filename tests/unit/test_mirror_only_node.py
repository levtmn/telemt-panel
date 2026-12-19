"""A node that has no direct entry point (only mirrors) is valid: links and alert rules."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.domain import alerts_rules as ar
from mtpanel.domain import entry_points as eps
from tests.unit.test_alerts_support import node, rule_input
from tests.unit.test_domain_support import SECRET_A, make_entry, make_node

SETTINGS = Settings.model_validate({"env": "dev"})


async def _only_mirrors(session: AsyncSession) -> int:
    n = await make_node(session)
    for i, ip in enumerate(("10.99.3.222", "10.99.3.223")):
        await make_entry(
            session,
            n.id,
            kind="mirror",
            host=f"front{i}.example.net",
            label=f"Фронт {i}",
            mirror_source_ip=ip,
            backend_host="10.66.0.11",
            backend_port=8444,
            settings=SETTINGS,
        )
    return n.id


async def test_links_are_built_from_the_mirrors_alone(session: AsyncSession) -> None:
    await _only_mirrors(session)
    links = await eps.preview_links(session, secret=SECRET_A)
    assert [link.host for link in links] == ["front0.example.net", "front1.example.net"]
    assert all(link.url.startswith("tg://proxy?server=front") for link in links)
    assert len(await eps.list_link_entry_points(session)) == 2


async def test_listing_and_effective_backends_work_without_a_direct_entry(
    session: AsyncSession,
) -> None:
    await _only_mirrors(session)
    rows = await eps.list_entry_points(session)
    assert {r.kind for r in rows} == {"mirror"}
    assert {r.effective_backend for r in rows} == {("10.66.0.11", 8444)}


def _entries() -> tuple[Any, ...]:
    from tests.unit.test_alerts_support import entry

    return tuple(
        entry(i, 1, kind="mirror", label=f"Фронт {i}", mirror_source_ip=f"10.99.3.{220 + i}")
        for i in (1, 2)
    )


def test_alert_rules_do_not_fire_for_a_node_with_only_mirrors() -> None:
    inp = rule_input(
        nodes=(
            node(
                1,
                censorship_domains=frozenset({"www.example.com"}),
                mirror_ips_seen=frozenset(),
            ),
        ),
        entries=_entries(),
    )
    for rule in ("entry_sni_missing", "proxy_protocol_misconfig"):
        findings = list(ar.RULES[rule](inp, ar.DEFAULT_THRESHOLDS))
        assert findings, rule
        assert not any(f.condition_met or f.undecided for f in findings), rule
    assert [
        f.subject_key for f in ar.run_rules(inp, ar.DEFAULT_THRESHOLDS).findings if f.condition_met
    ] == []


def test_alert_rules_still_catch_a_real_problem_on_a_mirror_only_node() -> None:
    inp = rule_input(
        nodes=(node(1, censorship_domains=frozenset({"www.example.com"}),
                    mirror_ips_seen=frozenset({"10.99.3.221"})),),
        entries=_entries(),
    )  # fmt: skip
    met = {
        f.subject_key
        for rule in ("entry_sni_missing", "proxy_protocol_misconfig")
        for f in ar.RULES[rule](inp, ar.DEFAULT_THRESHOLDS)
        if f.condition_met
    }
    assert met == {"entry:1"}
