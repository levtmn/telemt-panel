"""Entry points from a links file: plan, verification, apply (``--links-file``).

Planning (:func:`plan_link_sync`) reads the database (a read-only session is enough) and decides,
per ``[[links]]`` table of the file, whether its entry point is created, updated or already right
(matched by ``(host, port, tls_domain)``), and which existing entry points the file does not
mention. The latter are retired only with ``--retire-missing-links``; otherwise they stay and, if
they are visible in links, show up as differences.

Verification compares, for a sample user, the links the new panel would produce *after* the plan
is applied (:func:`mtpanel.links.build_links` over the resulting entry points) with the links the
file describes (the legacy formula of :mod:`mtpanel.importer.verify`, same host, port, TLS domain
and order). The ``ru_blocked`` mark does not change a link, so it is not a difference; it does
change the order users get (marked links last), and both sides are put in that order. The result
is ``identical`` or a list of differences; it never holds a secret.

Applying (:func:`apply_link_sync`) goes through :mod:`mtpanel.domain.entry_points` only, so the
audit rows (actor ``import``) and every validation are the ones the UI gets.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.db.enums import NodeStatus
from mtpanel.db.models import EntryPoint, Node
from mtpanel.domain import entry_points as entry_points_domain
from mtpanel.domain.entry_points import SAMPLE_SECRET, normalize_backend_host
from mtpanel.domain.errors import DomainError
from mtpanel.importer.apply import ImportApplyError
from mtpanel.importer.legacy import LegacyLink, safe_name
from mtpanel.importer.linksfile import LinksFile, LinkSpec
from mtpanel.importer.verify import LinkVerification, legacy_link_url
from mtpanel.links import build_links
from mtpanel.timeutil import Clock

__all__ = [
    "LINKS_ACTOR",
    "ExtraItem",
    "LinkItem",
    "LinkSyncApplied",
    "LinkSyncPlan",
    "apply_link_sync",
    "plan_link_sync",
]

#: The ``actor`` of the audit rows written for entry points.
LINKS_ACTOR: Final = "import"

_UPDATABLE_FIELDS: Final = (
    "node_id",
    "kind",
    "label",
    "tls_domain",
    "mirror_source_ip",
    "backend_host",
    "backend_port",
    "sort_order",
    "in_links",
    "ru_blocked",
)
_ORDER_SHOWN: Final = 10


@dataclass(frozen=True, slots=True)
class LinkItem:
    """What happens to the entry point of one ``[[links]]`` table."""

    spec: LinkSpec
    action: Literal["create", "update", "unchanged", "invalid"]
    #: The values the entry point must have (``backend_host`` normalised); empty if invalid.
    desired: dict[str, Any] = field(default_factory=dict)
    #: Names of the fields that differ (``update`` only).
    changes: tuple[str, ...] = ()
    entry_id: int | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ExtraItem:
    """A live entry point of the panel that the links file does not mention."""

    entry_id: int
    label: str
    host: str
    port: int
    in_links: bool
    action: Literal["retire", "keep"]
    tls_domain: str = ""


@dataclass(frozen=True, slots=True)
class LinkSyncApplied:
    created: int = 0
    updated: int = 0
    retired: int = 0

    @property
    def changed(self) -> bool:
        return bool(self.created or self.updated or self.retired)


@dataclass(frozen=True, slots=True)
class LinkSyncPlan:
    """The entry-point part of an import run (immutable)."""

    items: tuple[LinkItem, ...]
    extras: tuple[ExtraItem, ...]
    problems: tuple[str, ...]
    retire_missing: bool
    verification: LinkVerification

    def count(self, action: str) -> int:
        return sum(1 for item in self.items if item.action == action)

    @property
    def retiring(self) -> tuple[ExtraItem, ...]:
        return tuple(extra for extra in self.extras if extra.action == "retire")

    @property
    def pending_changes(self) -> int:
        """Writes a sync would still make (zero means the database already matches the file)."""
        return self.count("create") + self.count("update") + len(self.retiring)


@dataclass(frozen=True, slots=True)
class _Effective:
    host: str
    port: int
    tls_domain: str
    label: str
    sort_order: int
    order_key: int
    ru_blocked: bool = False


def _address(ep: Any) -> tuple[str, int, str]:
    """The identity of an entry point: ``(host, port, lower(tls_domain))``."""
    return ep.host.lower(), ep.port, ep.tls_domain.lower()


def _desired(spec: LinkSpec, node_id: int, backend_host: str | None) -> dict[str, Any]:
    return {
        "node_id": node_id,
        "kind": spec.kind,
        "label": spec.label,
        "tls_domain": spec.tls_domain,
        "mirror_source_ip": spec.mirror_source_ip,
        "backend_host": backend_host,
        "backend_port": spec.backend_port,
        "sort_order": spec.sort_order,
        "in_links": spec.in_links,
        "ru_blocked": spec.ru_blocked,
    }


def _compare(
    specs: tuple[LinkSpec, ...], effective: list[_Effective], secret: str
) -> LinkVerification:
    """Sample-user link check of the file (``specs``) against ``effective`` (panel, in order)."""
    expected = [spec for spec in specs if spec.in_links]
    expected_urls = {
        spec.address: legacy_link_url(
            secret, LegacyLink(spec.index, spec.label, spec.host, spec.tls_domain, spec.port)
        )
        for spec in expected
    }
    actual_urls: dict[tuple[str, int, str], str] = {}
    for ep in effective:
        actual_urls.setdefault(_address(ep), build_links(secret, [ep])[0].url)
    by_address = {_address(ep): ep for ep in effective}

    differences: list[str] = []
    for spec in expected:
        if spec.address not in actual_urls:
            differences.append(
                f"missing: {spec.where} {spec.host}:{spec.port} would not be among the panel links"
            )
        elif actual_urls[spec.address] != expected_urls[spec.address]:
            panel = by_address[spec.address]
            differences.append(
                f"different: {spec.where} {spec.host}:{spec.port}: the panel link has TLS domain "
                f"{safe_name(panel.tls_domain)}, the file says {safe_name(spec.tls_domain)}"
            )
    in_file = {spec.address for spec in expected}
    extras = [ep for ep in effective if _address(ep) not in in_file]
    for ep in extras:
        differences.append(
            f"extra: the panel would also give {ep.host}:{ep.port} ({safe_name(ep.label)}), which "
            "is not in the links file (retire it with --retire-missing-links or hide it)"
        )
    # users get the unmarked links first, then the marked ones; the file order within each group
    in_user_order = [s for s in expected if not s.ru_blocked] + [
        s for s in expected if s.ru_blocked
    ]
    common = [s.address for s in in_user_order if s.address in actual_urls]
    panel_order = [_address(ep) for ep in effective if _address(ep) in set(common)]
    order_ok = panel_order == common
    if not order_ok:
        file_text = ", ".join(f"{h}:{p} ({d})" for h, p, d in common[:_ORDER_SHOWN])
        panel_text = ", ".join(f"{h}:{p} ({d})" for h, p, d in panel_order[:_ORDER_SHOWN])
        differences.append(f"order: the file lists {file_text}; the panel would give {panel_text}")

    status: Literal["identical", "mismatch"] = "mismatch" if differences else "identical"
    return LinkVerification(
        status=status,
        users_checked=1,
        users_identical=0 if differences else 1,
        legacy_link_count=len(expected),
        extra_entry_points=tuple(ep.label for ep in extras),
        order_ok=order_ok,
        notes=(
            "compared for a sample user; every user gets the same entry points",
            *(
                (f"{len(differences)} difference(s) between the links file and the panel",)
                if differences
                else ()
            ),
        ),
        source="links_file",
        differences=tuple(differences),
    )


async def plan_link_sync(
    session: AsyncSession,
    links: LinksFile,
    settings: Settings,
    *,
    retire_missing: bool = False,
    sample_secret: str | None = None,
) -> LinkSyncPlan:
    """Decide what a sync of ``links`` would do to the entry points; reads only.

    ``sample_secret`` is the secret of one imported user used for the link comparison (a fake one
    when there is none); it is never stored or printed.
    """
    problems = list(links.problems)
    # A retired node may share its name with a live one: ``removed`` rows first, the live one wins.
    nodes = {
        node.name: node
        for node in await session.scalars(
            select(Node).order_by((Node.status != "removed"), Node.id)
        )
    }
    rows = (
        await session.execute(
            select(EntryPoint, Node.status)
            .join(Node, Node.id == EntryPoint.node_id)
            .where(EntryPoint.retired_at.is_(None))
            .order_by(EntryPoint.sort_order, EntryPoint.id)
        )
    ).all()
    existing = {_address(ep): (ep, status) for ep, status in rows}

    items: list[LinkItem] = []
    matched: set[int] = set()
    for spec in links.specs:
        node = nodes.get(spec.node)
        reason: str | None = None
        backend_host: str | None = None
        if node is None:
            reason = f"node '{safe_name(spec.node)}' does not exist in the panel"
        elif node.status == NodeStatus.REMOVED:
            reason = f"node '{safe_name(spec.node)}' is removed"
        else:
            try:
                backend_host = normalize_backend_host(spec.backend_host, node, settings)
            except DomainError:
                reason = (
                    "'backend_host' must be the node's own address or its tunnel address "
                    "(a private address inside [net] awg_subnets)"
                )
        if reason is not None or node is None:
            problems.append(f"{spec.where}: {reason}")
            items.append(LinkItem(spec, "invalid", reason=reason))
            continue
        desired = _desired(spec, node.id, backend_host)
        found = existing.get(spec.address)
        if found is None:
            items.append(LinkItem(spec, "create", desired))
            continue
        entry, _status = found
        matched.add(entry.id)
        changes = tuple(name for name in _UPDATABLE_FIELDS if getattr(entry, name) != desired[name])
        items.append(
            LinkItem(
                spec,
                "update" if changes else "unchanged",
                desired,
                changes,
                entry_id=entry.id,
            )
        )

    extras = tuple(
        ExtraItem(
            ep.id,
            ep.label,
            ep.host,
            ep.port,
            bool(ep.in_links),
            "retire" if retire_missing else "keep",
            ep.tls_domain,
        )
        for ep, _status in existing.values()
        if ep.id not in matched
    )

    verification: LinkVerification
    if problems:
        verification = LinkVerification(
            status="not_checked",
            notes=("the links file has problems: fix them, then the links are compared",),
            source="links_file",
        )
    else:
        effective = _effective_entry_points(items, existing, extras, nodes)
        verification = _compare(links.specs, effective, sample_secret or SAMPLE_SECRET)
    return LinkSyncPlan(tuple(items), extras, tuple(problems), retire_missing, verification)


def _effective_entry_points(
    items: list[LinkItem],
    existing: dict[tuple[str, int, str], tuple[EntryPoint, str]],
    extras: tuple[ExtraItem, ...],
    nodes: dict[str, Node],
) -> list[_Effective]:
    """The entry points users get links for once the plan is applied, in link order.

    Mirrors :func:`mtpanel.domain.entry_points.list_link_entry_points`: not retired, ``in_links``,
    node not removed, ordered like the users get them: unmarked (``ru_blocked``) first, each group
    by ``(sort_order, id)``; new ones sort after old ones on a tie.
    """
    out: list[_Effective] = []
    for item in items:
        spec = item.spec
        if not item.desired or not spec.in_links:
            continue
        order_key = item.entry_id if item.entry_id is not None else 1 << 40 | spec.index
        out.append(
            _Effective(
                spec.host,
                spec.port,
                spec.tls_domain,
                spec.label,
                spec.sort_order,
                order_key,
                spec.ru_blocked,
            )
        )
    for extra in extras:
        if extra.action == "retire" or not extra.in_links:
            continue
        entry, status = next((ep, st) for ep, st in existing.values() if ep.id == extra.entry_id)
        if status == NodeStatus.REMOVED:
            continue
        out.append(
            _Effective(
                entry.host,
                entry.port,
                entry.tls_domain,
                entry.label,
                entry.sort_order,
                entry.id,
                bool(entry.ru_blocked),
            )
        )
    out.sort(key=lambda ep: (ep.ru_blocked, ep.sort_order, ep.order_key))
    return out


async def apply_link_sync(
    session: AsyncSession,
    plan: LinkSyncPlan,
    settings: Settings,
    *,
    clock: Clock,
) -> LinkSyncApplied:
    """Write ``plan`` through the entry-point domain (inside the caller's write transaction)."""
    if plan.problems:
        raise ImportApplyError("the links file has problems: " + "; ".join(plan.problems))
    created = updated = retired = 0
    for item in plan.items:
        spec = item.spec
        try:
            if item.action == "create":
                d = item.desired
                await entry_points_domain.create_entry_point(
                    session,
                    actor=LINKS_ACTOR,
                    node_id=d["node_id"],
                    kind=d["kind"],
                    label=d["label"],
                    host=spec.host,
                    port=spec.port,
                    tls_domain=d["tls_domain"],
                    mirror_source_ip=d["mirror_source_ip"],
                    backend_host=d["backend_host"],
                    backend_port=d["backend_port"],
                    sort_order=d["sort_order"],
                    in_links=d["in_links"],
                    ru_blocked=d["ru_blocked"],
                    settings=settings,
                    clock=clock,
                )
                created += 1
            elif item.action == "update" and item.entry_id is not None:
                await entry_points_domain.update_entry_point(
                    session,
                    item.entry_id,
                    actor=LINKS_ACTOR,
                    settings=settings,
                    clock=clock,
                    **{name: item.desired[name] for name in item.changes},
                )
                updated += 1
        except DomainError as exc:
            raise ImportApplyError(
                f"cannot register {spec.where}: invalid {exc.field or 'value'}"
            ) from exc
    for extra in plan.retiring:
        try:
            await entry_points_domain.retire_entry_point(
                session, extra.entry_id, actor=LINKS_ACTOR, clock=clock
            )
        except DomainError as exc:
            raise ImportApplyError(
                f"cannot retire {extra.host}:{extra.port} ({extra.tls_domain})"
            ) from exc
        retired += 1
    return LinkSyncApplied(created, updated, retired)
