"""Planning of the legacy import: legacy state + a snapshot of the panel database -> a plan.

:func:`plan_import` is a pure function (no I/O, no clock reads other than the injected clock):
it decides, for every legacy user, whether the sync would *create*, *update*, leave *unchanged*
or *skip* it, and why. :func:`load_db_state` reads the snapshot it needs; it works on a
read-only session, which is what makes the dry-run read-only.

Ownership of fields (what a repeated ``--sync`` may overwrite)
--------------------------------------------------------------
Until the cutover the legacy files are the master (design 12.2: "the import is repeated as the old
panel changes"), so a sync overwrites the *legacy-owned* fields of an existing user: ``secret``,
``expires_at`` / ``expiry_nonstandard`` / ``expiry_applied_at``, ``status`` (see below) and, when
the user has a record in ``users_meta.json``, ``email``, ``notify_email`` and ``legacy_peak_*``.
Everything the legacy format does not know (plan, ``display_name``, ``category``, ``notes``,
``devices_override``, payments, periods) belongs to the panel and is never touched on update.

``status``: a legacy ``user_enabled = false`` disables an *active* user (``disabled_reason =
'admin'``) and a legacy-enabled user re-enables a user disabled with reason ``admin``. A user
disabled in the panel for ``payment_rejected`` or ``abuse`` stays disabled (those reasons do not
exist in the legacy format, so the legacy side cannot be "more right").

Everything unknown is reported, never guessed: a user whose username, secret or expiry cannot be
trusted is *skipped* (never imported as "no expiry" or with a repaired secret) and listed with the
reason.

Design choices where section 12.1 is silent
-------------------------------------------
* A user whose username differs from another one **only by case** is skipped together with its
  twin(s): the panel enforces case-insensitive uniqueness and picking a winner silently could
  hand a secret to the wrong person. The same applies to a legacy name that differs only by case
  from an existing panel user.
* An expiry whose Moscow year is outside 2000..2100 (the bounds of ``domain.users``) is
  skipped and reported: the UI could never edit it, and it is almost certainly a typo. Every
  other moment is imported as it is (``expiry_nonstandard`` when it is not 23:59 Moscow).
* Secrets keep their case (``AB...`` stays ``AB...``): the links must stay byte-identical.
* A secret shared by two legacy users is imported as it is (it is what runs in production) and
  reported as a warning.
* Users that vanished from the legacy files are soft-deleted only when they were created by an
  earlier import (they have a ``subscription_periods`` row with ``source='import'``), no node is
  in ``managed`` mode (design 12.1), and the deletion is not a mass deletion (see
  :data:`MASS_DELETE_MIN`). Users the panel created itself are never touched.
* Once a node is in ``managed`` mode the panel is the master (renewals, payments and secret
  rotations happen there) and the legacy files are stale. A sync that would then *update* an
  existing user from them is a blocker (``allow_managed_overwrite`` lifts it): it would silently
  undo paid renewals. Creating users the panel has never seen stays allowed.
* ``[[links]]`` become entry points only when ``--node-name`` and ``--node-ips`` say which node
  they belong to (see :class:`ImportOptions`); otherwise they are reported and left for the
  admin to register. An entry point that already exists with the same
  ``(host, port, tls_domain)`` is never modified (one front address may serve several TLS names).
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import secret_fingerprint
from mtpanel.db.enums import DisabledReason, NodeMode, NodeStatus, PeriodSource, UserStatus
from mtpanel.db.models import EntryPoint, Node, Plan, SubscriptionPeriod, User
from mtpanel.db.seed import IMPORT_PLAN_CODE
from mtpanel.domain.entry_points import SORT_STEP, normalize_host
from mtpanel.domain.errors import ValidationError
from mtpanel.domain.nodes import NODE_NAME_RE, validate_hostname, validate_port
from mtpanel.domain.users import RESERVED_USERNAMES
from mtpanel.importer.legacy import (
    FileStatus,
    LegacyLink,
    LegacyState,
    LegacyUser,
    NotificationLog,
    safe_name,
)
from mtpanel.importer.linksfile import LinksFile
from mtpanel.links import USER_NAME_RE
from mtpanel.timeutil import Clock, SystemClock, expiry_date, is_standard_expiry

__all__ = [
    "EXPIRY_MAX_YEAR",
    "EXPIRY_MIN_YEAR",
    "MASS_DELETE_MIN",
    "REVIEW_TAG",
    "Action",
    "DbEntryPoint",
    "DbNode",
    "DbPlan",
    "DbState",
    "DbUser",
    "EffectiveEntryPoint",
    "EntryPointItem",
    "ImportOptions",
    "ImportPlan",
    "MissingItem",
    "NodeItem",
    "PlanNotes",
    "UserItem",
    "UserTarget",
    "fixed_clock",
    "load_db_state",
    "plan_import",
]

#: The review tag put on users without an expiry (design 12.1: tag «проверить»). It is the
#: ``category`` of the user, or a prefix of ``notes`` when the user already has a category.
REVIEW_TAG: Final = "проверить"

#: A deletion of at least this many users that is also more than a quarter of the users imported
#: so far (or any deletion when the source holds no valid user at all) needs ``allow_mass_delete``:
#: a truncated or wrong file would otherwise tombstone everybody, and a tombstoned username can
#: never be used again.
MASS_DELETE_MIN: Final = 10
_MASS_DELETE_FRACTION: Final = 4  # delete > 1/4 of the imported users
_KEEP_PANEL_ONLY: Final = "created in the panel"

#: Years the panel accepts for an expiry (the bounds of ``domain.users``): an imported moment
#: outside them could never be edited in the UI and is almost certainly a typo.
EXPIRY_MIN_YEAR: Final = 2000
EXPIRY_MAX_YEAR: Final = 2100

#: The other ports ``create_node`` gives a new node (its defaults); the proxy port of a node to be
#: registered must differ from them (``create_node`` refuses clashing ports).
_NODE_PORT_DEFAULTS: Final = {8443: "mirror", 9091: "API", 22: "SSH"}

_LABEL_MAX: Final = 64
_DISPLAY_NAME_MAX: Final = 200
_CATEGORY_MAX: Final = 64
_NOTES_MAX: Final = 4000
_EMAIL_MAX: Final = 254
# Same shape as the domain's e-mail check (no whitespace, no second "@", none of the characters
# that structure an address header), so an imported address can be edited in the UI later.
_ADDRESS_CHAR: Final = r'[^@\s,;:<>()\[\]\\"]'
_EMAIL_RE: Final = re.compile(rf"{_ADDRESS_CHAR}{{1,64}}@{_ADDRESS_CHAR}+\.{_ADDRESS_CHAR}+")


class Action(StrEnum):
    """What the sync does with one legacy user."""

    CREATE = "create"
    UPDATE = "update"
    UNCHANGED = "unchanged"
    SKIP = "skip"


class _FixedClock:
    """A clock that always reads ``now`` (all rows of one import share one timestamp)."""

    def __init__(self, now: int) -> None:
        self._now = now

    def now(self) -> int:
        return self._now


def fixed_clock(now: int) -> Clock:
    """A :class:`~mtpanel.timeutil.Clock` frozen at ``now``."""
    return _FixedClock(now)


@dataclass(frozen=True, slots=True)
class ImportOptions:
    """How the import behaves; every field has a safe default.

    ``node_name`` + ``node_ips`` (given together) say that the legacy ``[[links]]`` whose
    ``server`` is one of ``node_ips`` are the *direct* entry points of that node: they are
    registered as ``kind='direct'`` entry points, and the node is reused when it exists. A node
    that does not exist is created (``layout='legacy'``, ``mode='observe'``) from the first IPv4
    address of ``node_ips``, the TLS domain of its first link and ``node_awg_ip`` (required then:
    the importer cannot know the AmneziaWG address). Links of other servers (mirrors need a
    ``mirror_source_ip`` the legacy format does not have) stay unregistered and are reported.

    ``plan_code`` is the plan of users that have an expiry (users without one always get the
    system plan ``import``). ``allow_mass_delete`` lifts the mass-deletion guard.
    ``allow_managed_overwrite`` lifts the guard that stops a sync from overwriting existing users
    with legacy values once a node is in ``managed`` mode (see :func:`plan_import`).
    """

    clock: Clock = field(default_factory=SystemClock)
    actor: str = "cli"
    plan_code: str = IMPORT_PLAN_CODE
    node_name: str | None = None
    node_ips: tuple[str, ...] = ()
    node_awg_ip: str | None = None
    allow_mass_delete: bool = False
    allow_managed_overwrite: bool = False
    #: The old panel's link list (``--links-file``); replaces the legacy ``[[links]]`` check.
    links_file: LinksFile | None = None
    #: With a links file: retire entry points the file does not list (``--retire-missing-links``).
    retire_missing_links: bool = False


# ---------------------------------------------------------------------------
# Database snapshot
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DbUser:
    """The columns of an existing user that the planner compares."""

    id: int
    username: str
    is_system: bool
    status: str
    disabled_reason: str | None
    secret: str = field(repr=False)
    expires_at: int | None = None
    expiry_nonstandard: bool = False
    expiry_applied_at: int | None = None
    email: str | None = None
    notify_email: bool = True
    legacy_peak_ips: int | None = None
    legacy_peak_at: int | None = None
    category: str | None = None
    notes: str | None = None
    imported: bool = False  # has a subscription_periods row with source='import'


@dataclass(frozen=True, slots=True)
class DbPlan:
    id: int
    code: str
    is_active: bool


@dataclass(frozen=True, slots=True)
class DbNode:
    """A node row (removed ones included: their name and AWG address stay taken)."""

    id: int
    name: str
    status: str
    mode: str
    awg_ip: str | None = None


@dataclass(frozen=True, slots=True)
class DbEntryPoint:
    """A non-retired entry point with the status of its node."""

    id: int
    node_id: int
    node_status: str
    kind: str
    label: str
    host: str
    port: int
    tls_domain: str
    sort_order: int
    in_links: bool
    ru_blocked: bool = False


@dataclass(frozen=True, slots=True)
class DbState:
    """What the planner needs to know about the database."""

    users: dict[str, DbUser] = field(default_factory=dict)
    plans: dict[str, DbPlan] = field(default_factory=dict)
    nodes: dict[str, DbNode] = field(default_factory=dict)
    entry_points: tuple[DbEntryPoint, ...] = ()

    @property
    def managed_nodes(self) -> int:
        """Nodes (not removed) in ``managed`` mode."""
        return sum(
            1
            for node in self.nodes.values()
            if node.mode == NodeMode.MANAGED and node.status != NodeStatus.REMOVED
        )


async def load_db_state(session: AsyncSession) -> DbState:
    """Read the snapshot the planner needs. Read-only: safe on a ``read_session``."""
    imported = set(
        (
            await session.scalars(
                select(SubscriptionPeriod.user_id)
                .where(SubscriptionPeriod.source == PeriodSource.IMPORT.value)
                .distinct()
            )
        ).all()
    )
    users: dict[str, DbUser] = {}
    rows = await session.execute(
        select(
            User.id,
            User.username,
            User.is_system,
            User.status,
            User.disabled_reason,
            User.secret,
            User.expires_at,
            User.expiry_nonstandard,
            User.expiry_applied_at,
            User.email,
            User.notify_email,
            User.legacy_peak_ips,
            User.legacy_peak_at,
            User.category,
            User.notes,
        )
    )
    for row in rows:
        users[row.username] = DbUser(
            id=row.id,
            username=row.username,
            is_system=bool(row.is_system),
            status=row.status,
            disabled_reason=row.disabled_reason,
            secret=row.secret,
            expires_at=row.expires_at,
            expiry_nonstandard=bool(row.expiry_nonstandard),
            expiry_applied_at=row.expiry_applied_at,
            email=row.email,
            notify_email=bool(row.notify_email),
            legacy_peak_ips=row.legacy_peak_ips,
            legacy_peak_at=row.legacy_peak_at,
            category=row.category,
            notes=row.notes,
            imported=row.id in imported,
        )
    plans = {
        row.code: DbPlan(row.id, row.code, bool(row.is_active))
        for row in await session.execute(select(Plan.id, Plan.code, Plan.is_active))
    }
    nodes = {
        row.name: DbNode(row.id, row.name, row.status, row.mode, row.awg_ip)
        for row in await session.execute(
            select(Node.id, Node.name, Node.status, Node.mode, Node.awg_ip).order_by(
                (Node.status != "removed"), Node.id
            )  # a retired node may share its name with a live one: the live one comes last, wins
        )
    }
    entry_rows = await session.execute(
        select(
            EntryPoint.id,
            EntryPoint.node_id,
            Node.status,
            EntryPoint.kind,
            EntryPoint.label,
            EntryPoint.host,
            EntryPoint.port,
            EntryPoint.tls_domain,
            EntryPoint.sort_order,
            EntryPoint.in_links,
            EntryPoint.ru_blocked,
        )
        .join(Node, Node.id == EntryPoint.node_id)
        .where(EntryPoint.retired_at.is_(None))
        .order_by(EntryPoint.sort_order, EntryPoint.id)
    )
    entry_points = tuple(
        DbEntryPoint(
            id=row.id,
            node_id=row.node_id,
            node_status=row.status,
            kind=row.kind,
            label=row.label,
            host=row.host,
            port=row.port,
            tls_domain=row.tls_domain,
            sort_order=row.sort_order,
            in_links=bool(row.in_links),
            ru_blocked=bool(row.ru_blocked),
        )
        for row in entry_rows
    )
    return DbState(users, plans, nodes, entry_points)


# ---------------------------------------------------------------------------
# Plan dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UserTarget:
    """The desired values of one imported user (``secret`` stays out of ``repr``)."""

    display_name: str
    secret: str = field(repr=False)
    plan_code: str
    expires_at: int | None
    expiry_nonstandard: bool
    expiry_applied_at: int | None
    status: str
    disabled_reason: str | None
    email: str | None
    notify_email: bool
    legacy_peak_ips: int | None
    legacy_peak_at: int | None
    category: str | None
    notes: str | None


@dataclass(frozen=True, slots=True)
class UserItem:
    """The decision for one legacy user."""

    username: str
    action: Action
    reasons: tuple[str, ...] = ()
    changes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    secret_fp: str | None = None
    target: UserTarget | None = None
    db_user_id: int | None = None
    no_expiry: bool = False
    expired: bool = False
    review_tag: bool = False
    limits: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MissingItem:
    """A panel user that is no longer in the legacy files."""

    username: str
    user_id: int
    action: Literal["delete", "keep"]
    reason: str


@dataclass(frozen=True, slots=True)
class NodeItem:
    """The node the entry points are attached to."""

    name: str
    action: Literal["reuse", "create"]
    node_id: int | None = None
    public_ipv4: str | None = None
    awg_ip: str | None = None
    tls_domain: str | None = None
    listen_port: int | None = None


@dataclass(frozen=True, slots=True)
class EntryPointItem:
    """The decision for one legacy ``[[links]]`` entry."""

    index: int
    label: str
    action: Literal["create", "exists", "unregistered"]
    reason: str | None = None
    host: str | None = None
    port: int | None = None
    tls_domain: str | None = None
    sort_order: int | None = None
    db_id: int | None = None
    node_name: str | None = None


@dataclass(frozen=True, slots=True)
class EffectiveEntryPoint:
    """An entry point as users will get it after the sync (existing + planned)."""

    host: str
    port: int
    tls_domain: str
    label: str
    sort_order: int
    order_key: int
    legacy_index: int | None
    ru_blocked: bool = False


@dataclass(frozen=True, slots=True)
class PlanNotes:
    """Non-secret facts about the legacy files that the report shows."""

    files: tuple[FileStatus, ...] = ()
    telemt_only: tuple[str, ...] = ()
    meta_only: tuple[str, ...] = ()
    limit_counts: dict[str, int] = field(default_factory=dict)
    users_with_limits: int = 0
    other_access_keys: tuple[str, ...] = ()
    other_sections: tuple[str, ...] = ()
    orphans: dict[str, tuple[str, ...]] = field(default_factory=dict)
    meta_unknown_keys: tuple[str, ...] = ()
    meta_unknown_top_level: tuple[str, ...] = ()
    template_names: tuple[str, ...] = ()
    users_with_sent_flags: int = 0
    users_with_last_seen: int = 0
    log: NotificationLog | None = None
    log_unknown_users: int = 0
    config_reported_only: tuple[str, ...] = ()
    config_paths: tuple[tuple[str, str], ...] = ()
    links_defaulted: bool = False
    uppercase_secrets: int = 0
    shared_secret_users: int = 0
    kept_panel_only: int = 0


@dataclass(frozen=True, slots=True)
class ImportPlan:
    """Everything a sync would do. Immutable; :func:`mtpanel.importer.apply.apply_plan` obeys it."""

    now: int
    options: ImportOptions
    users: tuple[UserItem, ...]
    missing: tuple[MissingItem, ...]
    node: NodeItem | None
    entry_points: tuple[EntryPointItem, ...]
    blockers: tuple[str, ...]
    warnings: tuple[str, ...]
    notes: PlanNotes
    db_entry_points: tuple[DbEntryPoint, ...] = ()

    def counts(self) -> dict[str, int]:
        """Users per action (all four keys always present)."""
        out = {action.value: 0 for action in Action}
        for item in self.users:
            out[item.action.value] += 1
        return out

    @property
    def skipped(self) -> tuple[UserItem, ...]:
        return tuple(item for item in self.users if item.action is Action.SKIP)

    @property
    def deletions(self) -> tuple[MissingItem, ...]:
        return tuple(item for item in self.missing if item.action == "delete")

    @property
    def pending_changes(self) -> int:
        """Writes a sync would still make (zero means the database already matches)."""
        counts = self.counts()
        return (
            counts["create"]
            + counts["update"]
            + len(self.deletions)
            + sum(1 for ep in self.entry_points if ep.action == "create")
            + (1 if self.node is not None and self.node.action == "create" else 0)
        )

    def effective_entry_points(self) -> list[EffectiveEntryPoint]:
        """The entry points users get links for after the sync, in link order.

        Mirrors :func:`mtpanel.domain.entry_points.list_link_entry_points`: not retired,
        ``in_links``, node not removed, ordered like the users get them (entry points marked
        ``ru_blocked`` last, each group by ``(sort_order, id)``); planned entry points sort after
        existing ones with an equal ``sort_order``.
        """
        by_db_id = {ep.db_id: ep.index for ep in self.entry_points if ep.db_id is not None}
        out: list[EffectiveEntryPoint] = []
        for db in self.db_entry_points:
            if db.in_links and db.node_status != NodeStatus.REMOVED:
                out.append(
                    EffectiveEntryPoint(
                        db.host,
                        db.port,
                        db.tls_domain,
                        db.label,
                        db.sort_order,
                        db.id,
                        by_db_id.get(db.id),
                        db.ru_blocked,
                    )
                )
        for item in self.entry_points:
            if item.action == "create" and item.host and item.port and item.tls_domain:
                out.append(
                    EffectiveEntryPoint(
                        item.host,
                        item.port,
                        item.tls_domain,
                        item.label,
                        item.sort_order if item.sort_order is not None else 0,
                        1 << 40 | item.index,
                        item.index,
                    )
                )
        out.sort(key=lambda ep: (ep.ru_blocked, ep.sort_order, ep.order_key))
        return out


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _clean_text(
    value: str | None, max_len: int, *, multiline: bool = False
) -> tuple[str | None, bool]:
    """NFC-normalised, stripped text without control characters and lone surrogates.

    Returns ``(text, was_clipped)``; ``text`` is ``None`` when nothing is left.
    """
    if value is None:
        return None, False
    kept: list[str] = []
    for char in unicodedata.normalize("NFC", value):
        category = unicodedata.category(char)
        if char in "\n\r\t":
            kept.append(char if multiline else " ")
        elif category in {"Cc", "Cf", "Cs"}:
            # "Cs": a lone surrogate (JSON allows the escape \ud800) cannot be encoded as UTF-8,
            # so SQLite would refuse the row half way through a sync the dry-run called fine
            continue
        else:
            kept.append(char)
    text = "".join(kept).strip()
    if not text:
        return None, False
    if len(text) > max_len:
        return text[:max_len].rstrip(), True
    return text, False


def _apply_review_tag(category: str | None, notes: str | None) -> tuple[str | None, str | None]:
    """Tag a user for review: the category, or a notes prefix when a category exists already."""
    if category is None:
        return REVIEW_TAG, notes
    if REVIEW_TAG in category.lower() or (notes is not None and REVIEW_TAG in notes.lower()):
        return category, notes
    tagged = REVIEW_TAG if notes is None else f"{REVIEW_TAG}. {notes}"
    return category, tagged[:_NOTES_MAX]


def _decide_status(
    db_status: str, db_reason: str | None, legacy_enabled: bool
) -> tuple[str, str | None]:
    """The status after a sync (see the module docstring for the rules)."""
    if not legacy_enabled:
        if db_status == UserStatus.ACTIVE:
            return UserStatus.DISABLED.value, DisabledReason.ADMIN.value
        return db_status, db_reason
    if db_status == UserStatus.DISABLED and db_reason == DisabledReason.ADMIN:
        return UserStatus.ACTIVE.value, None
    return db_status, db_reason


def _link_key_host(server: str) -> str:
    """Host part of a link for matching with entry points (never raises)."""
    try:
        return normalize_host(server)
    except ValidationError:
        text = server.strip().lower()
        return text[1:-1] if text.startswith("[") and text.endswith("]") else text


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


def _case_groups(users: Iterable[LegacyUser]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for user in users:
        if USER_NAME_RE.match(user.username):
            groups[user.username.lower()].append(user.username)
    return {key: names for key, names in groups.items() if len(names) > 1}


def _plan_user(
    user: LegacyUser,
    *,
    now: int,
    plan_code: str,
    meta_present: bool,
    db: DbUser | None,
    ci_db: dict[str, list[DbUser]],
    case_group: list[str] | None,
    shared_secret: bool,
) -> UserItem:
    name = user.username
    reasons: list[str] = []
    warnings: list[str] = []

    name_ok = USER_NAME_RE.match(name) is not None
    if not name_ok:
        reasons.append("username does not match [A-Za-z0-9_.-]{1,64}")
    elif name.lower() in RESERVED_USERNAMES:
        reasons.append("username is reserved for the system")
    if case_group is not None:
        others = ", ".join(safe_name(other) for other in case_group if other != name)
        reasons.append(f"username differs only by case from: {others}")
    if name_ok and db is None:
        twins = [other.username for other in ci_db.get(name.lower(), []) if other.username != name]
        if twins:
            reasons.append(
                "username differs only by case from existing panel user: "
                + ", ".join(safe_name(twin) for twin in twins)
            )
    if db is not None:
        if db.is_system:
            reasons.append("username belongs to a system user of the panel")
        elif db.status == UserStatus.DELETED:
            reasons.append("username belonged to a deleted panel user and is never reused")
    if user.secret is None:
        reasons.append(user.secret_problem or "secret is invalid")
    if user.enabled_problem:
        reasons.append(user.enabled_problem)

    expires_at: int | None = None
    nonstandard = False
    expiry = user.expires
    if expiry is not None:
        if expiry.problem or expiry.moment is None:
            reasons.append("expiry: " + (expiry.problem or "cannot be parsed"))
        else:
            try:
                year = expiry_date(expiry.moment).year
                nonstandard = not is_standard_expiry(expiry.moment)
            except (ValueError, OverflowError):
                reasons.append("expiry: moment is outside the supported date range")
            else:
                if EXPIRY_MIN_YEAR <= year <= EXPIRY_MAX_YEAR:
                    expires_at = expiry.moment
                else:
                    reasons.append(
                        f"expiry: year {year} is outside {EXPIRY_MIN_YEAR}..{EXPIRY_MAX_YEAR}"
                    )
            if expiry.assumed_utc:
                warnings.append("expiry has no UTC offset and was taken as UTC")

    meta = user.meta
    if meta is not None:
        warnings.extend(f"users_meta: {problem}" for problem in meta.problems)
    if shared_secret:
        warnings.append("secret is shared with another legacy user")
    if user.secret is not None and user.secret != user.secret.lower():
        warnings.append("secret has upper-case hex digits (kept as is so the links stay identical)")

    secret = user.secret
    fingerprint = secret_fingerprint(secret) if secret is not None else None
    if reasons or secret is None:
        return UserItem(
            username=name,
            action=Action.SKIP,
            reasons=tuple(reasons),
            warnings=tuple(warnings),
            secret_fp=fingerprint,
            db_user_id=db.id if db is not None else None,
            limits=user.limits,
        )

    no_expiry = expires_at is None
    expired = expires_at is not None and expires_at <= now

    display, clipped = _clean_text(meta.display_name if meta else None, _DISPLAY_NAME_MAX)
    if clipped:
        warnings.append("display_name was clipped")
    category, clipped = _clean_text(meta.category if meta else None, _CATEGORY_MAX)
    if clipped:
        warnings.append("category was clipped")
    notes, clipped = _clean_text(meta.notes if meta else None, _NOTES_MAX, multiline=True)
    if clipped:
        warnings.append("notes were clipped")

    email: str | None = None
    email_invalid = False
    if meta is not None and meta.email is not None:
        candidate, _ = _clean_text(meta.email, _EMAIL_MAX + 1)
        if (
            candidate is not None
            and len(candidate) <= _EMAIL_MAX
            and _EMAIL_RE.fullmatch(candidate)
        ):
            email = candidate
        else:
            email_invalid = True
            warnings.append("e-mail address is invalid and was not imported")
    notify_email = meta.notify if meta is not None else False
    legacy_enabled = user.enabled
    status, reason = _decide_status(
        UserStatus.ACTIVE.value, None, legacy_enabled
    )  # the status of a NEW user

    plan_for_user = IMPORT_PLAN_CODE if no_expiry else plan_code
    review_tag = False

    if db is None:
        if no_expiry:
            category, notes = _apply_review_tag(category, notes)
            review_tag = True
        target = UserTarget(
            display_name=display or name,
            secret=secret,
            plan_code=plan_for_user,
            expires_at=expires_at,
            expiry_nonstandard=nonstandard,
            expiry_applied_at=expires_at if expired else None,
            status=status,
            disabled_reason=reason,
            email=email,
            notify_email=notify_email,
            legacy_peak_ips=meta.peak_ips if meta else None,
            legacy_peak_at=meta.peak_at if meta else None,
            category=category,
            notes=notes,
        )
        return UserItem(
            username=name,
            action=Action.CREATE,
            warnings=tuple(warnings),
            secret_fp=fingerprint,
            target=target,
            no_expiry=no_expiry,
            expired=expired,
            review_tag=review_tag,
            limits=user.limits,
        )

    # --- existing user: only legacy-owned fields are compared (see the module docstring)
    changes: list[str] = []
    new_status, new_reason = _decide_status(db.status, db.disabled_reason, legacy_enabled)
    if legacy_enabled and db.status == UserStatus.DISABLED and new_status == UserStatus.DISABLED:
        warnings.append(f"kept disabled in the panel (reason: {db.disabled_reason})")
    if db.secret != secret:
        changes.append("secret")
    if db.expires_at != expires_at:
        changes.append("expires_at")
    if db.expiry_nonstandard != nonstandard:
        changes.append("expiry_nonstandard")
    applied = expires_at if expired else db.expiry_applied_at
    if applied != db.expiry_applied_at:
        changes.append("expiry_applied_at")
    if (new_status, new_reason) != (db.status, db.disabled_reason):
        changes.append("status")
    new_email, new_notify = db.email, db.notify_email
    peak_ips, peak_at = db.legacy_peak_ips, db.legacy_peak_at
    if meta_present and meta is not None:
        if not email_invalid:
            new_email = email
        new_notify = notify_email
        if meta.peak_ips is not None:
            peak_ips = meta.peak_ips
        if meta.peak_at is not None:
            peak_at = meta.peak_at
    if new_email != db.email:
        changes.append("email")
    if new_notify != db.notify_email:
        changes.append("notify_email")
    if peak_ips != db.legacy_peak_ips:
        changes.append("legacy_peak_ips")
    if peak_at != db.legacy_peak_at:
        changes.append("legacy_peak_at")
    new_category, new_notes = db.category, db.notes
    if no_expiry and db.expires_at is not None:  # the expiry was removed in the legacy panel
        new_category, new_notes = _apply_review_tag(db.category, db.notes)
        if (new_category, new_notes) != (db.category, db.notes):
            changes.append("review_tag")
            review_tag = True
    target = UserTarget(
        display_name=display or name,
        secret=secret,
        plan_code=plan_for_user,
        expires_at=expires_at,
        expiry_nonstandard=nonstandard,
        expiry_applied_at=applied,
        status=new_status,
        disabled_reason=new_reason,
        email=new_email,
        notify_email=new_notify,
        legacy_peak_ips=peak_ips,
        legacy_peak_at=peak_at,
        category=new_category,
        notes=new_notes,
    )
    return UserItem(
        username=name,
        action=Action.UPDATE if changes else Action.UNCHANGED,
        changes=tuple(changes),
        warnings=tuple(warnings),
        secret_fp=fingerprint,
        target=target,
        db_user_id=db.id,
        no_expiry=no_expiry,
        expired=expired,
        review_tag=review_tag,
        limits=user.limits,
    )


# ---------------------------------------------------------------------------
# Node and entry points
# ---------------------------------------------------------------------------


def _normalize_node_ips(options: ImportOptions, blockers: list[str]) -> tuple[str, ...]:
    out: list[str] = []
    for raw in options.node_ips:
        try:
            out.append(normalize_host(raw))
        except ValidationError:
            blockers.append(f"--node-ips: {safe_name(raw)} is not a usable IP address or hostname")
    return tuple(out)


def _plan_entry_points(
    links: tuple[LegacyLink, ...],
    db: DbState,
    options: ImportOptions,
    settings: Settings,
    blockers: list[str],
    warnings: list[str],
) -> tuple[NodeItem | None, tuple[EntryPointItem, ...]]:
    node_ips = _normalize_node_ips(options, blockers)
    node_name = options.node_name
    db_node = db.nodes.get(node_name) if node_name is not None else None
    if node_name is not None and not NODE_NAME_RE.fullmatch(node_name):
        blockers.append("--node-name must be a lowercase slug (a-z, 0-9, '-', '_'; at most 32)")
        node_name = None
    if db_node is not None and db_node.status == NodeStatus.REMOVED:
        blockers.append(f"node {safe_name(db_node.name)} is removed; pick another --node-name")
        node_name = None

    by_address = {(ep.host.lower(), ep.port, ep.tls_domain.lower()): ep for ep in db.entry_points}
    items: list[EntryPointItem] = []
    first_new: EntryPointItem | None = None
    claimed: dict[tuple[str, int, str], int] = {}  # triple -> index of the link that took it
    for link in links:
        key_host = _link_key_host(link.server)
        label, clipped = _clean_text(link.label, _LABEL_MAX)
        label = label or f"link {link.index + 1}"
        if clipped:
            warnings.append(f"[[links]] #{link.index + 1}: label was clipped")
        address = (key_host, link.port, link.domain.strip().lower())
        if address in claimed:
            items.append(
                EntryPointItem(
                    link.index,
                    label,
                    "unregistered",
                    f"same server, port and TLS domain as link #{claimed[address] + 1}; entry "
                    "points are unique per (host, port, TLS domain)",
                )
            )
            continue
        claimed[address] = link.index
        existing = by_address.get(address)
        if existing is not None:
            if existing.node_status == NodeStatus.REMOVED:
                items.append(
                    EntryPointItem(
                        link.index,
                        label,
                        "unregistered",
                        "an entry point with this address belongs to a removed node",
                        db_id=existing.id,
                    )
                )
            elif not existing.in_links:
                items.append(
                    EntryPointItem(
                        link.index,
                        label,
                        "unregistered",
                        "an entry point with this address exists but is hidden from links",
                        db_id=existing.id,
                    )
                )
            else:
                items.append(EntryPointItem(link.index, label, "exists", db_id=existing.id))
            continue
        if node_name is None:
            reason = (
                "no --node-name/--node-ips given: register this entry point in the panel"
                if options.node_name is None
                else "the node given by --node-name cannot be used"
            )
            items.append(EntryPointItem(link.index, label, "unregistered", reason))
            continue
        if key_host not in node_ips:
            items.append(
                EntryPointItem(
                    link.index,
                    label,
                    "unregistered",
                    "server is not one of --node-ips (a mirror? register it by hand with its "
                    "source IP)",
                )
            )
            continue
        # the server is one of the (already validated and normalised) --node-ips
        host = key_host
        problems: list[str] = []
        tls_domain: str | None = None
        try:
            tls_domain = validate_hostname(link.domain, field="tls_domain", label="TLS domain")
        except ValidationError:
            problems.append("domain is not a valid hostname")
        try:
            validate_port(link.port, field="port", label="port")
        except ValidationError:
            problems.append("port is invalid")
        if problems or tls_domain is None:
            items.append(EntryPointItem(link.index, label, "unregistered", "; ".join(problems)))
            continue
        item = EntryPointItem(
            link.index,
            label,
            "create",
            host=host,
            port=link.port,
            tls_domain=tls_domain,
            sort_order=(link.index + 1) * SORT_STEP,
            node_name=node_name,
        )
        first_new = first_new or item
        items.append(item)

    node_item: NodeItem | None = None
    if node_name is not None:
        if db_node is not None:
            node_item = NodeItem(node_name, "reuse", node_id=db_node.id)
        elif first_new is None:
            warnings.append(
                f"node {node_name} does not exist and no [[links]] server matches --node-ips: "
                "nothing was registered"
            )
        else:
            public_ipv4 = next(
                (ip for ip in node_ips if _is_ipv4(ip)),
                None,
            )
            if public_ipv4 is None:
                blockers.append("--node-ips: an IPv4 address is needed to register a new node")
            elif not _is_public_ipv4(public_ipv4):
                blockers.append(
                    "--node-ips: a new node needs a public (global) IPv4 address, "
                    f"{public_ipv4} is not one"
                )
            awg_ip = options.node_awg_ip
            if awg_ip is None:
                blockers.append(
                    f"node {node_name} does not exist: pass --node-awg-ip so it can be registered "
                    "(or register the node in the panel first)"
                )
            else:
                try:
                    awg = ipaddress.IPv4Address(awg_ip)
                except ValueError:
                    blockers.append("--node-awg-ip is not a valid IPv4 address")
                else:
                    if awg.is_loopback and str(awg) != "127.0.0.1":
                        blockers.append("--node-awg-ip: only 127.0.0.1 is accepted as loopback")
                    elif awg.is_loopback:
                        pass  # the loopback node: the control host's own telemt
                    elif not any(awg in net for net in settings.net.allowed_subnets):
                        subnets = ", ".join(str(net) for net in settings.net.allowed_subnets)
                        blockers.append(f"--node-awg-ip is outside the AWG subnets {subnets}")
                    elif _awg_is_reserved(awg, settings):
                        blockers.append(
                            f"--node-awg-ip {awg} is the network, broadcast, hub or probe address "
                            "of the AWG subnet"
                        )
                    holder = _awg_holder(db, awg)
                    if holder is not None:
                        blockers.append(
                            f"--node-awg-ip {awg} is already used by node {safe_name(holder)}"
                        )
            if first_new.port is not None and first_new.port in _NODE_PORT_DEFAULTS:
                blockers.append(
                    f"link #{first_new.index + 1} uses port {first_new.port}, which a new node "
                    f"reserves for its {_NODE_PORT_DEFAULTS[first_new.port]} port: register the "
                    "node in the panel first and pass its --node-name"
                )
            node_item = NodeItem(
                node_name,
                "create",
                public_ipv4=public_ipv4,
                awg_ip=awg_ip,
                tls_domain=first_new.tls_domain,
                listen_port=first_new.port,
            )
    return node_item, tuple(items)


def _awg_is_reserved(awg: ipaddress.IPv4Address, settings: Settings) -> bool:
    """The AWG addresses ``create_node`` refuses besides "outside the subnet" (design 11.7)."""
    for subnet in settings.net.allowed_subnets:
        if (
            awg in subnet
            and subnet.prefixlen <= 30
            and awg in (subnet.network_address, subnet.broadcast_address)
        ):
            return True
    return awg in (settings.net.hub_awg_ip, settings.net.probe_awg_ip)


def _awg_holder(db: DbState, awg: ipaddress.IPv4Address) -> str | None:
    """The name of the node that already has this AWG address (``None`` when it is free).

    ``create_node`` refuses a taken address, removed nodes included; checking here lets the
    dry-run predict that refusal.
    """
    return next((node.name for node in db.nodes.values() if node.awg_ip == str(awg)), None)


def _is_public_ipv4(text: str) -> bool:
    """The rule of ``domain.nodes`` for a node's ``public_ipv4`` (design 11.7), checked early.

    ``create_node`` stays the authority; this only lets a dry-run predict its refusal.
    """
    ip = ipaddress.IPv4Address(text)
    return ip.is_global and not (
        ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved
    )


def _is_ipv4(text: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(text), ipaddress.IPv4Address)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# plan_import
# ---------------------------------------------------------------------------


def plan_import(
    legacy: LegacyState,
    db_state: DbState,
    settings: Settings,
    options: ImportOptions | None = None,
) -> ImportPlan:
    """Decide what a sync of ``legacy`` into the database described by ``db_state`` would do.

    Pure: no I/O; the time comes from ``options.clock`` (one reading, stored as ``plan.now``).
    ``settings`` supplies the AmneziaWG subnet that a node to be registered must live in.
    Problems that make a sync unsafe are returned as ``blockers`` (global limits, an unusable
    ``--node-*`` option, a mass deletion, an unknown ``--plan``); everything else is per-item.
    """
    opts = options if options is not None else ImportOptions()
    now = opts.clock.now()
    blockers: list[str] = []
    warnings: list[str] = []

    for key, value in legacy.access.global_limits:
        blockers.append(
            f"[access] {key} = {value}: a global limit restricts every user; remove it from "
            "telemt.toml by hand before the migration"
        )
    if opts.plan_code != IMPORT_PLAN_CODE:
        chosen = db_state.plans.get(opts.plan_code)
        if chosen is None or not chosen.is_active:
            blockers.append(f"--plan {safe_name(opts.plan_code)}: no such active plan")
    if (opts.node_name is None) != (not opts.node_ips):
        blockers.append("--node-name and --node-ips must be given together")

    case_groups = _case_groups(legacy.users)
    ci_db: dict[str, list[DbUser]] = defaultdict(list)
    for db_user in db_state.users.values():
        ci_db[db_user.username.lower()].append(db_user)
    owners: dict[str, int] = defaultdict(int)
    for user in legacy.users:
        if user.secret is not None:
            owners[user.secret.lower()] += 1

    items = tuple(
        _plan_user(
            user,
            now=now,
            plan_code=opts.plan_code,
            meta_present=legacy.meta.present,
            db=db_state.users.get(user.username),
            ci_db=ci_db,
            case_group=case_groups.get(user.username.lower()),
            shared_secret=user.secret is not None and owners[user.secret.lower()] > 1,
        )
        for user in legacy.users
    )

    updates = sum(1 for item in items if item.action is Action.UPDATE)
    if updates and db_state.managed_nodes and not opts.allow_managed_overwrite:
        blockers.append(
            f"{updates} existing user(s) would be overwritten from the legacy files, but "
            f"{db_state.managed_nodes} node(s) are in managed mode, so the panel is the master "
            "and the legacy files are stale (pass --allow-managed-overwrite to force it)"
        )

    legacy_names = {user.username for user in legacy.users}
    missing = _plan_missing(db_state, legacy_names, items, opts, blockers)

    # A links file replaces the legacy ``[[links]]``: entry points come from it (importer.linksync).
    use_config_links = opts.links_file is None
    links = legacy.config.links if legacy.config is not None and use_config_links else ()
    if legacy.config is not None and legacy.config.links_defaulted and use_config_links:
        warnings.append(
            "config.toml has no [[links]]: the legacy panel would have served its built-in "
            "placeholder link; nothing to verify"
        )
    if legacy.config is None and opts.node_name is not None and use_config_links:
        warnings.append("--node-name needs --config (the legacy [[links]]): nothing registered")
    node_item, entry_items = _plan_entry_points(links, db_state, opts, settings, blockers, warnings)

    notes = _build_notes(legacy, items, db_state, missing)
    return ImportPlan(
        now=now,
        options=opts,
        users=items,
        missing=missing,
        node=node_item,
        entry_points=entry_items,
        blockers=tuple(blockers),
        warnings=tuple(warnings),
        notes=notes,
        db_entry_points=db_state.entry_points,
    )


def _plan_missing(
    db_state: DbState,
    legacy_names: set[str],
    items: tuple[UserItem, ...],
    opts: ImportOptions,
    blockers: list[str],
) -> tuple[MissingItem, ...]:
    """Panel users absent from the legacy files, and what to do with them."""
    managed = db_state.managed_nodes > 0
    live_imported = [
        u
        for u in db_state.users.values()
        if u.imported and not u.is_system and u.status != UserStatus.DELETED
    ]
    out: list[MissingItem] = []
    for user in db_state.users.values():
        if user.username in legacy_names or user.is_system or user.status == UserStatus.DELETED:
            continue
        if not user.imported:
            out.append(MissingItem(user.username, user.id, "keep", _KEEP_PANEL_ONLY))
        elif managed:
            out.append(MissingItem(user.username, user.id, "keep", "a node is in managed mode"))
        else:
            out.append(
                MissingItem(user.username, user.id, "delete", "no longer in the legacy files")
            )
    deletions = sum(1 for item in out if item.action == "delete")
    valid_source = sum(1 for item in items if item.action is not Action.SKIP)
    if deletions and not opts.allow_mass_delete:
        mass = deletions >= MASS_DELETE_MIN and deletions * _MASS_DELETE_FRACTION > len(
            live_imported
        )
        if valid_source == 0 or mass:
            blockers.append(
                f"{deletions} imported users are missing from the legacy files "
                f"({len(live_imported)} imported so far): refusing a mass deletion, check that "
                "the right telemt.toml was given (or pass --allow-mass-delete)"
            )
    return tuple(out)


def _build_notes(
    legacy: LegacyState,
    items: tuple[UserItem, ...],
    db_state: DbState,
    missing: tuple[MissingItem, ...],
) -> PlanNotes:
    telemt_names = {user.username for user in legacy.users}
    meta_unknown = sorted(
        {key for user in legacy.users if user.meta for key in user.meta.unknown_keys}
        | {key for meta in legacy.meta.users.values() for key in meta.unknown_keys}
    )
    config = legacy.config
    config_paths: list[tuple[str, str]] = []
    if config is not None:
        for label, value in (
            ("config_path", config.telemt_config_path),
            ("service_name", config.telemt_service_name),
            ("api_url", config.telemt_api_url),
        ):
            if value is not None:
                config_paths.append((label, value))
    return PlanNotes(
        files=legacy.files,
        telemt_only=(
            tuple(user.username for user in legacy.users if user.meta is None)
            if legacy.meta.present
            else ()
        ),
        meta_only=legacy.meta_only,
        limit_counts=dict(legacy.access.limit_counts),
        users_with_limits=sum(1 for user in legacy.users if user.limits),
        other_access_keys=legacy.access.other_access_keys,
        other_sections=legacy.access.other_sections,
        orphans=dict(legacy.access.orphans),
        meta_unknown_keys=tuple(meta_unknown),
        meta_unknown_top_level=legacy.meta.unknown_top_level,
        template_names=legacy.meta.template_names,
        users_with_sent_flags=sum(1 for u in legacy.users if u.meta and u.meta.sent_flags),
        users_with_last_seen=sum(1 for u in legacy.users if u.meta and u.meta.has_last_seen),
        log=legacy.log if legacy.log.present else None,
        log_unknown_users=sum(1 for name in legacy.log.by_user if name not in telemt_names),
        config_reported_only=config.reported_only if config is not None else (),
        config_paths=tuple(config_paths),
        links_defaulted=bool(config is not None and config.links_defaulted),
        uppercase_secrets=sum(
            1 for u in legacy.users if u.secret is not None and u.secret != u.secret.lower()
        ),
        shared_secret_users=sum(
            1 for item in items for w in item.warnings if w.startswith("secret is shared")
        ),
        kept_panel_only=sum(1 for m in missing if m.reason == _KEEP_PANEL_ONLY),
    )
