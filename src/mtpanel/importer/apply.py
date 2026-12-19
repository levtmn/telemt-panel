"""Applying an :class:`~mtpanel.importer.plan.ImportPlan` (``mtpanel import legacy --sync``).

:func:`apply_plan` takes the caller's session and **never commits**: the caller opens exactly one
``write_tx`` around "load the database state, plan, verify the links, apply" so that the whole
sync is atomic and cannot race another writer. Any exception propagates and the transaction rolls
back, leaving the database as it was.

Every mutation writes an audit row (``user.import``, ``user.import_update``, ``user.delete``,
``node.create``, ``entry_point.create``) plus one ``import.legacy`` summary row, and *only* when
something changed: applying a plan that has nothing to do writes nothing at all (that is what
makes a repeated sync idempotent, including ``updated_at`` and the row counts).

What is written for a new user: the ``users`` row (``rev = 1``, ``expiry_applied_at`` already
set for an expired user so the worker does not announce a legacy expiry), a
``subscription_periods`` row with ``source='import'`` and the ``node_user_state`` rows for the
live nodes (``applied_rev = 0``, so the first managed pass looks at every user).

``rev`` of an existing user moves exactly when the nodes have to be told something: a new secret,
a new ``expires_at``, a new ``status`` and a newly set ``expiry_applied_at`` (the cut marker of
design 7.4, which the worker sets in the same statement that bumps ``rev``). Profile fields (e-mail,
``notify_email``, the legacy peak, ``expiry_nonstandard``) and the review tag never move it.

Notifications are *not* created: the legacy notification log is only reported (the
suppressed/sent ``notifications`` rows of design 12.1 belong to the notification center, M4).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import secret_fingerprint
from mtpanel.db.enums import EntryKind, PeriodSource
from mtpanel.db.models import Plan, SubscriptionPeriod, User
from mtpanel.db.seed import IMPORT_PLAN_CODE, ensure_system_plans
from mtpanel.domain import audit
from mtpanel.domain import entry_points as entry_points_domain
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain import users as users_domain
from mtpanel.domain.errors import DomainError
from mtpanel.importer.plan import Action, ImportPlan, UserItem, UserTarget, fixed_clock
from mtpanel.timeutil import expiry_date

__all__ = ["ApplyResult", "ImportApplyError", "apply_plan"]

#: Changes that alter what the nodes must be told: the desired tuple (secret, enabled, expiry) and
#: ``expiry_applied_at``. The latter is the cut marker of design 7.4, which the worker sets in the
#: same statement that bumps ``rev``: whoever marks a cut as applied must also make the pair dirty,
#: or the worker (it skips rows whose marker equals ``expires_at``) never pushes the ``/disable``.
_REV_CHANGES = frozenset({"secret", "expires_at", "status", "expiry_applied_at"})
_CHUNK = 500


class ImportApplyError(Exception):
    """The plan cannot be applied (the caller's transaction must roll back).

    The message never holds a secret: a database error is reported by its type only, because the
    text of a SQLAlchemy error quotes the statement *and its parameters* (the user's secret).
    """


@dataclass(frozen=True, slots=True)
class ApplyResult:
    """What :func:`apply_plan` did."""

    created: int = 0
    updated: int = 0
    unchanged: int = 0
    skipped: int = 0
    deleted: int = 0
    node_created: bool = False
    entry_points_created: int = 0
    sync_rows_created: int = 0

    @property
    def changed(self) -> bool:
        """True when anything was written."""
        return bool(
            self.created
            or self.updated
            or self.deleted
            or self.node_created
            or self.entry_points_created
        )


def _database_error_text(exc: SQLAlchemyError) -> str:
    """``exc`` for a message: its type and, for SQLite, SQLite's own wording.

    SQLite names the constraint or the table ("UNIQUE constraint failed: users.username"), never
    the offending value. The SQLAlchemy text is not used at all: it quotes the statement and its
    parameters, which hold the secret of the user being written.
    """
    name = type(exc).__name__
    orig = getattr(exc, "orig", None)
    if isinstance(orig, sqlite3.Error):
        detail = "".join(c if " " <= c <= "~" else "?" for c in str(orig))[:200]
        return f"{name}: {detail}" if detail else name
    return name


def _fingerprint(secret: str) -> str:
    """Fingerprint of a secret, tolerant of a malformed one found in the database."""
    try:
        return secret_fingerprint(secret)
    except ValueError:
        return audit.secret_fingerprint(secret)


async def _plan_ids(session: AsyncSession, plan: ImportPlan) -> dict[str, int]:
    """``plan code -> id`` for every plan a user to be created needs."""
    codes = {
        item.target.plan_code
        for item in plan.users
        if item.action is Action.CREATE and item.target is not None
    }
    if not codes:
        return {}
    ids: dict[str, int] = {}
    if IMPORT_PLAN_CODE in codes:
        system = await ensure_system_plans(session, now=plan.now)
        ids.update({code: row.id for code, row in system.items()})
    for code in codes - set(ids):
        row = (
            await session.execute(select(Plan.id, Plan.is_active).where(Plan.code == code))
        ).first()
        if row is None or not row.is_active:
            raise ImportApplyError(f"plan {code!r} does not exist or is not active")
        ids[code] = row.id
    return ids


def _new_user(item: UserItem, target: UserTarget, plan_id: int, now: int) -> User:
    return User(
        username=item.username,
        display_name=target.display_name,
        is_system=False,
        status=target.status,
        disabled_reason=target.disabled_reason,
        category=target.category,
        plan_id=plan_id,
        secret=target.secret,
        expires_at=target.expires_at,
        expiry_nonstandard=target.expiry_nonstandard,
        expiry_applied_at=target.expiry_applied_at,
        rev=1,
        email=target.email,
        notify_email=target.notify_email,
        notify_telegram=True,
        notes=target.notes,
        legacy_peak_ips=target.legacy_peak_ips,
        legacy_peak_at=target.legacy_peak_at,
        created_at=now,
        updated_at=now,
    )


async def _create_users(
    session: AsyncSession, plan: ImportPlan, plan_ids: dict[str, int], actor: str
) -> list[int]:
    now = plan.now
    pairs: list[tuple[UserItem, UserTarget, User]] = []
    for item in plan.users:
        if item.action is not Action.CREATE or item.target is None:
            continue
        user = _new_user(item, item.target, plan_ids[item.target.plan_code], now)
        session.add(user)
        pairs.append((item, item.target, user))
    await session.flush()  # assigns the ids
    for item, target, user in pairs:
        session.add(
            SubscriptionPeriod(
                user_id=user.id,
                prev_plan_id=None,
                new_plan_id=user.plan_id,
                prev_expires_at=None,
                new_expires_at=target.expires_at,
                base_date=expiry_date(now).isoformat(),
                source=PeriodSource.IMPORT.value,
                comment="Импорт из legacy",
                created_at=now,
                created_by=actor,
            )
        )
        await audit.record(
            session,
            actor=actor,
            action="user.import",
            entity_type="user",
            entity_id=user.id,
            summary=f"Импортирован пользователь {user.username}",
            diff={
                "username": user.username,
                "plan_id": user.plan_id,
                "expires_at": target.expires_at,
                "expiry_nonstandard": target.expiry_nonstandard,
                "status": target.status,
                "disabled_reason": target.disabled_reason,
                "secret_fp": _fingerprint(target.secret),
                "review_tag": item.review_tag,
            },
            now=now,
        )
    return [user.id for _, _, user in pairs]


def _apply_changes(user: User, item: UserItem, target: UserTarget) -> dict[str, object]:
    """Copy the changed fields of ``target`` onto ``user``; returns the audit diff."""
    diff: dict[str, object] = {}
    for name in item.changes:
        if name == "secret":
            diff["secret_fp"] = {
                "from": _fingerprint(user.secret),
                "to": _fingerprint(target.secret),
            }
            user.secret = target.secret
        elif name == "status":
            diff["status"] = {"from": user.status, "to": target.status}
            diff["disabled_reason"] = {"from": user.disabled_reason, "to": target.disabled_reason}
            user.status = target.status
            user.disabled_reason = target.disabled_reason
        elif name == "review_tag":
            diff["category"] = {"from": user.category, "to": target.category}
            diff["notes_changed"] = True
            user.category = target.category
            user.notes = target.notes
        else:
            old = getattr(user, name)
            new = getattr(target, name)
            diff[name] = {"from": old, "to": new}
            setattr(user, name, new)
    return diff


async def _update_users(session: AsyncSession, plan: ImportPlan, actor: str) -> int:
    now = plan.now
    items = [i for i in plan.users if i.action is Action.UPDATE and i.target is not None]
    count = 0
    for start in range(0, len(items), _CHUNK):
        chunk = items[start : start + _CHUNK]
        ids = [i.db_user_id for i in chunk if i.db_user_id is not None]
        rows = {u.id: u for u in await session.scalars(select(User).where(User.id.in_(ids)))}
        for item in chunk:
            user = rows.get(item.db_user_id) if item.db_user_id is not None else None
            if user is None or item.target is None or user.username != item.username:
                raise ImportApplyError(
                    f"user {item.username!r} changed or vanished since the plan was made"
                )
            old_expiry = user.expires_at
            diff = _apply_changes(user, item, item.target)
            user.updated_at = now
            if _REV_CHANGES & set(item.changes):
                user.rev += 1
            if "expires_at" in item.changes:
                session.add(
                    SubscriptionPeriod(
                        user_id=user.id,
                        prev_plan_id=user.plan_id,
                        new_plan_id=user.plan_id,
                        prev_expires_at=old_expiry,
                        new_expires_at=user.expires_at,
                        base_date=(
                            expiry_date(old_expiry) if old_expiry is not None else expiry_date(now)
                        ).isoformat(),
                        source=PeriodSource.IMPORT.value,
                        comment="Синхронизация срока с legacy",
                        created_at=now,
                        created_by=actor,
                    )
                )
            await audit.record(
                session,
                actor=actor,
                action="user.import_update",
                entity_type="user",
                entity_id=user.id,
                summary=f"Обновлён из legacy пользователь {user.username}: "
                + ", ".join(item.changes),
                diff=diff,
                now=now,
            )
            count += 1
    return count


async def apply_plan(session: AsyncSession, plan: ImportPlan, settings: Settings) -> ApplyResult:
    """Write ``plan`` using the caller's session (inside the caller's ``write_tx``).

    Refuses (``ImportApplyError``) a plan that has blockers. A plan with nothing to change
    writes nothing. ``settings`` is needed only to register a node (the AWG subnet check).
    Domain validation failures of the node or an entry point surface as
    :class:`ImportApplyError` with an English message (the domain's own text is Russian), and so
    does any database error, reduced to its type (see :class:`ImportApplyError`). Whatever is
    raised, the caller's transaction has to roll back: nothing here commits or repairs it.
    """
    try:
        return await _apply_plan(session, plan, settings)
    except SQLAlchemyError as exc:
        # ``from None``: the original error (and the secret in its parameters) stays out of any
        # traceback that is printed or logged
        raise ImportApplyError(f"database error ({_database_error_text(exc)})") from None


async def _apply_plan(session: AsyncSession, plan: ImportPlan, settings: Settings) -> ApplyResult:
    if plan.blockers:
        raise ImportApplyError("the plan has blockers: " + "; ".join(plan.blockers))
    actor = plan.options.actor
    now = plan.now
    clock = fixed_clock(now)
    counts = plan.counts()

    node_id: int | None = plan.node.node_id if plan.node is not None else None
    node_created = False
    if plan.node is not None and plan.node.action == "create":
        spec = plan.node
        if spec.public_ipv4 is None or spec.awg_ip is None or spec.tls_domain is None:
            raise ImportApplyError(f"node {spec.name!r}: not enough data to register it")
        try:
            row = await nodes_domain.create_node(
                session,
                actor=actor,
                name=spec.name,
                public_ipv4=spec.public_ipv4,
                awg_ip=spec.awg_ip,
                tls_domain=spec.tls_domain,
                listen_port=spec.listen_port or 443,
                layout="legacy",
                notes="Зарегистрирована импортом из legacy",
                settings=settings,
                clock=clock,
            )
        except DomainError as exc:
            raise ImportApplyError(
                f"cannot register node {spec.name!r}: invalid {exc.field or 'value'}"
            ) from exc
        node_id, node_created = row.id, True

    plan_ids = await _plan_ids(session, plan)
    new_ids = await _create_users(session, plan, plan_ids, actor)
    updated = await _update_users(session, plan, actor)

    deleted = 0
    for missing in plan.deletions:
        await users_domain.soft_delete_user(session, missing.user_id, actor=actor, clock=clock)
        deleted += 1

    created_entries = 0
    for entry in plan.entry_points:
        if entry.action != "create":
            continue
        if node_id is None or entry.host is None or entry.tls_domain is None or entry.port is None:
            raise ImportApplyError(f"link #{entry.index + 1}: no node to attach it to")
        try:
            await entry_points_domain.create_entry_point(
                session,
                actor=actor,
                node_id=node_id,
                kind=EntryKind.DIRECT.value,
                label=entry.label,
                host=entry.host,
                tls_domain=entry.tls_domain,
                port=entry.port,
                sort_order=entry.sort_order,
                clock=clock,
            )
        except DomainError as exc:
            raise ImportApplyError(
                f"cannot register link #{entry.index + 1}: invalid {exc.field or 'value'}"
            ) from exc
        created_entries += 1

    sync_rows = 0
    if new_ids:
        sync_rows = await nodes_domain.ensure_node_user_states(session, user_ids=new_ids)

    result = ApplyResult(
        created=len(new_ids),
        updated=updated,
        unchanged=counts["unchanged"],
        skipped=counts["skip"],
        deleted=deleted,
        node_created=node_created,
        entry_points_created=created_entries,
        sync_rows_created=sync_rows,
    )
    if result.changed:
        await audit.record(
            session,
            actor=actor,
            action="import.legacy",
            summary=(
                f"Импорт из legacy: создано {result.created}, обновлено {result.updated}, "
                f"удалено {result.deleted}, пропущено {result.skipped}"
            ),
            diff={
                "created": result.created,
                "updated": result.updated,
                "unchanged": result.unchanged,
                "skipped": result.skipped,
                "deleted": result.deleted,
                "node_created": result.node_created,
                "entry_points_created": result.entry_points_created,
            },
            now=now,
        )
    return result
