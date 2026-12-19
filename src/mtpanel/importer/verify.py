"""Link identity check (design 12.1, "mandatory check").

For every user the import would keep, the links the *new* panel will hand out
(:func:`mtpanel.links.build_links` over the entry points that exist or would be created) must be
byte-for-byte the links the *old* panel handed out for the same ``[[links]]``. Any difference
aborts a sync.

The old formula is re-implemented here, **independently** of :mod:`mtpanel.links`: it is copied
from ``v1-panel/app.py`` (``build_links``, lines 162-169) so that a bug in the new code cannot hide
behind itself. Do not "refactor" it to share code with ``mtpanel.links``.

Outcomes
--------
``identical``
    Every legacy link has an entry point and all links of every user are equal.
``pending``
    Nothing registered differs, but some legacy links have no entry point yet (the admin has not
    registered them, or ``--node-name``/``--node-ips`` did not cover them). The users' v2 links
    would be *fewer* than the legacy ones until that is done; this is reported, not an error.
``mismatch``
    A registered entry point produces other bytes (wrong domain, host written differently, port),
    users would get an *extra* link, or the order differs. A sync refuses to run.
``not_checked``
    No ``config.toml`` was given, so there is nothing to compare with.

The result never contains a secret: mismatches are ``(username, link index)`` pairs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Final, Literal

from mtpanel.importer.legacy import LegacyConfig, LegacyLink
from mtpanel.importer.plan import Action, EffectiveEntryPoint, ImportPlan
from mtpanel.links import build_links

__all__ = [
    "LinkMismatch",
    "LinkVerification",
    "legacy_link_url",
    "legacy_links",
    "verify_links",
]

# v1-panel/app.py:159 (SECRET_RE), verbatim.
_LEGACY_SECRET_RE: Final = re.compile(r"^[0-9a-fA-F]{32}$")


def legacy_link_url(secret: str, link: LegacyLink) -> str:
    """One legacy link, formula copied from ``v1-panel/app.py`` ``build_links``."""
    return "tg://proxy?server=%s&port=%d&secret=ee%s%s" % (  # noqa: UP031 - verbatim legacy
        link.server,
        int(link.port),
        secret,
        link.domain.encode().hex(),
    )


def legacy_links(secret: str, links: tuple[LegacyLink, ...]) -> list[str]:
    """All legacy links of one secret (``[]`` for a secret the legacy code rejects)."""
    if not secret or not _LEGACY_SECRET_RE.match(secret):
        return []
    return [legacy_link_url(secret, link) for link in links]


@dataclass(frozen=True, slots=True)
class LinkMismatch:
    """A user whose link number ``link_index`` (0-based, order of ``[[links]]``) differs."""

    username: str
    link_index: int


@dataclass(frozen=True, slots=True)
class LinkVerification:
    """Result of :func:`verify_links` (secret-free)."""

    status: Literal["identical", "pending", "mismatch", "not_checked"]
    users_checked: int = 0
    users_identical: int = 0
    legacy_link_count: int = 0
    mismatches: tuple[LinkMismatch, ...] = ()
    #: 0-based indexes of legacy links that have no entry point (existing or planned).
    unregistered: tuple[int, ...] = ()
    #: Labels of entry points users would get that are not in the legacy ``[[links]]``.
    extra_entry_points: tuple[str, ...] = ()
    order_ok: bool = True
    notes: tuple[str, ...] = field(default_factory=tuple)
    #: ``"config"`` (legacy ``[[links]]``) or ``"links_file"`` (``--links-file``).
    source: Literal["config", "links_file"] = "config"
    #: One printable line per difference found against a links file (empty otherwise).
    differences: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        """True when everything that can be compared is identical and nothing is pending."""
        return self.status == "identical"

    @property
    def summary(self) -> str:
        """``'N of N identical'`` (the headline of the report)."""
        return f"{self.users_identical} of {self.users_checked} identical"


def _new_url(secret: str, entry: EffectiveEntryPoint) -> str | None:
    """The link :func:`mtpanel.links.build_links` builds for ``entry`` (``None`` when invalid)."""
    try:
        built = build_links(secret, [entry])
    except ValueError:
        return None
    return built[0].url if built else None


def verify_links(plan: ImportPlan, legacy_config: LegacyConfig | None) -> LinkVerification:
    """Compare the legacy links with the links the new panel would build, for every kept user.

    A user is checked when the plan keeps it (create, update or unchanged); skipped users are
    not imported, so their links do not matter. ``plan.effective_entry_points()`` is the list of
    entry points users will get (existing ones that are visible in links, plus the planned ones);
    each is matched to a legacy link by address. The comparison is of the final URLs.
    """
    if legacy_config is None:
        return LinkVerification(
            status="not_checked",
            notes=("no config.toml given: the legacy [[links]] are unknown, nothing to compare",),
        )
    links = legacy_config.links
    kept = [
        (item.username, item.target.secret)
        for item in plan.users
        if item.action is not Action.SKIP and item.target is not None and item.target.secret
    ]
    effective = plan.effective_entry_points()
    matched: dict[int, EffectiveEntryPoint] = {}
    extras: list[EffectiveEntryPoint] = []
    for entry in effective:
        if entry.legacy_index is None or entry.legacy_index in matched:
            extras.append(entry)
        else:
            matched[entry.legacy_index] = entry
    unregistered = tuple(link.index for link in links if link.index not in matched)
    sequence = [e.legacy_index for e in effective if e.legacy_index in matched]
    order_ok = sequence == sorted(sequence)

    mismatches: list[LinkMismatch] = []
    differing_users: set[str] = set()
    for username, secret in kept:
        expected = legacy_links(secret, links)
        for index, entry in matched.items():
            if index >= len(expected) or _new_url(secret, entry) != expected[index]:
                mismatches.append(LinkMismatch(username, index))
                differing_users.add(username)

    structural = bool(extras) or not order_ok
    identical = 0
    if not structural and not unregistered:
        identical = len(kept) - len(differing_users)

    notes: list[str] = []
    if extras:
        notes.append(
            f"{len(extras)} entry point(s) that users would get are not in the legacy [[links]]: "
            "hide them from links (in_links off) or remove them before the cutover"
        )
    if not order_ok:
        notes.append("the order of the entry points differs from the order of the legacy [[links]]")
    if unregistered:
        notes.append(
            f"{len(unregistered)} of {len(links)} legacy link(s) have no entry point yet: users "
            "would get fewer links than before"
        )
    if mismatches:
        notes.append(
            f"{len(differing_users)} user(s) would get a different link than before "
            "(an entry point has another host, port or TLS domain than the legacy link)"
        )

    status: Literal["identical", "pending", "mismatch"]
    if mismatches or structural:
        status = "mismatch"
    elif unregistered:
        status = "pending"
    else:
        status = "identical"
    return LinkVerification(
        status=status,
        users_checked=len(kept),
        users_identical=identical,
        legacy_link_count=len(links),
        mismatches=tuple(mismatches),
        unregistered=unregistered,
        extra_entry_points=tuple(entry.label for entry in extras),
        order_ok=order_ok,
        notes=tuple(notes),
    )
