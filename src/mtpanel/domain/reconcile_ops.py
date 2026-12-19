"""Unknown users on a node: accept into the panel, or delete from the node (design 5.5.2).

"Unknown" is a user name the node holds that the panel has no live user for (and that is not
``_probe``). The panel never deletes one by itself; a human decides, here:

* **Accept** ("Принять в панель"): the secret comes from the node's own links (``links.tls``,
  ``ee<secret32><hex(domain)>``), the expiry and the ``enabled`` flag from the node, the plan is the
  system plan "Импорт (не назначен)", the ``subscription_periods`` row has ``source='node_accept'``.
  From then on the user is propagated to all nodes like any other. Accepting only *reads* from the
  node, so it is also what you do while the node is still observed.
* **Delete** ("Удалить с ноды"): MANUAL ONLY. It needs an explicit confirmation token (the exact
  user name typed by the admin), an audit row and a node that is ``managed`` and not paused (the
  same safety gate as every other mutation: no observe mode, no restore safe mode, no global or
  node pause, no panel clock guard).

How the web process asks the worker (there is no network access in the web process)
-----------------------------------------------------------------------------------
Table-free, durable and idempotent: one ``settings`` row per command,
``reconcile.cmd.<node id>.<kind>.<sha256(name)[:16]>``, value
``{"kind", "username", "state", "at", "by", "message"?, "done_at"?}``. :func:`request_accept` and
:func:`request_delete` (web side) write ``state='pending'`` and an audit row; the worker's
:func:`execute_commands` picks the pending ones up (oldest first), talks to the node through the
reconciler's client pool and records ``done`` or ``failed`` with a fixed Russian message (a text
that came from the node is never shown). A command older than :data:`COMMAND_TTL_S` is failed
instead of executed (an admin's click from last week must not delete anything today); finished
commands are removed after :data:`KEEP_RESULT_S`. Executing twice is harmless: accept finds the user
already in the panel, delete finds the user already gone.

Secrets never appear in messages, audit rows or logs: only user names and fingerprints do.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Final, Protocol

from sqlalchemy import delete, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import DisabledReason, NodeMode, NodeStatus, PeriodSource, UserStatus
from mtpanel.db.models import Node, Setting, SubscriptionPeriod, User
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import audit
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, is_row_id, now_ts
from mtpanel.domain.nodes import ensure_node_user_states
from mtpanel.domain.ops_query import load_observe_entries
from mtpanel.domain.probe_user import PROBE_USERNAME
from mtpanel.domain.sync_queue import load_gate
from mtpanel.links import USER_NAME_RE
from mtpanel.telemt.client import TelemtClient
from mtpanel.telemt.errors import TelemtError
from mtpanel.timeutil import Clock, expiry_date, is_standard_expiry

__all__ = [
    "COMMAND_PREFIX",
    "COMMAND_TTL_S",
    "KEEP_RESULT_S",
    "Command",
    "CommandOutcome",
    "UnknownEntry",
    "UnknownList",
    "accept_from_node",
    "execute_commands",
    "list_commands",
    "list_unknown",
    "request_accept",
    "request_accept_many",
    "request_delete",
]

_log = logging.getLogger("mtpanel.reconcile_ops")

#: ``settings`` key prefix of the commands (``reconcile.cmd.<node>.<kind>.<hash>``).
COMMAND_PREFIX: Final = "reconcile.cmd."
#: A pending command older than this is failed, not executed.
COMMAND_TTL_S: Final = 1800
#: Finished commands are kept this long (the screen shows the outcome), then removed.
KEEP_RESULT_S: Final = 86_400
#: Commands executed per :func:`execute_commands` call.
MAX_PER_STEP: Final = 20
#: At most this many names in one bulk request.
MAX_BULK: Final = 200

KIND_ACCEPT: Final = "accept"
KIND_DELETE: Final = "delete"
_KINDS: Final = (KIND_ACCEPT, KIND_DELETE)
_UNKNOWN_CLASS: Final = "unknown_user"

MSG_UNREADABLE: Final = (
    "Секрет пользователя нельзя прочитать с ноды: у неё нет fake-TLS ссылок. "
    "Узнайте секрет у пользователя (он есть в его ссылке) и создайте такого же пользователя "
    "в панели вручную с этим именем и секретом, либо удалите его с ноды."
)


# ---------------------------------------------------------------------------
# Value types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Command:
    """A queued or finished command (``state``: ``pending`` / ``done`` / ``failed``)."""

    key: str
    node_id: int
    kind: str
    username: str
    state: str
    at: int
    by: str
    message: str = ""
    done_at: int | None = None


@dataclass(frozen=True, slots=True)
class CommandOutcome:
    """What :func:`execute_commands` did with one command."""

    node_id: int
    kind: str
    username: str
    state: str
    message: str


@dataclass(frozen=True, slots=True)
class UnknownEntry:
    """One unknown name of a node as the screen shows it.

    ``reason`` is ``not_in_panel`` or ``deleted_in_panel`` (the panel holds a tombstone).
    ``acceptable`` is false for a name the panel cannot hold (not a valid telemt user name).
    ``command`` is the latest command for this name, if any.
    """

    username: str
    reason: str
    acceptable: bool
    command: Command | None = None


@dataclass(frozen=True, slots=True)
class UnknownList:
    """The unknown users of a node: the listed names and how many the summary did not list."""

    node_id: int
    observed_at: int | None
    entries: tuple[UnknownEntry, ...]
    unlisted: int


# ---------------------------------------------------------------------------
# Keys and storage
# ---------------------------------------------------------------------------


def _command_key(node_id: int, kind: str, username: str) -> str:
    digest = hashlib.sha256(username.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return f"{COMMAND_PREFIX}{node_id}.{kind}.{digest}"


def _parse_key(key: str) -> tuple[int, str] | None:
    parts = key.removeprefix(COMMAND_PREFIX).split(".")
    if len(parts) != 3 or not (parts[0].isascii() and parts[0].isdigit()):
        return None
    return (int(parts[0]), parts[1]) if parts[1] in _KINDS else None


def _decode(key: str, raw: str | None) -> Command | None:
    parsed = _parse_key(key)
    if parsed is None or raw is None:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    username, state, at = data.get("username"), data.get("state"), data.get("at")
    if (
        not isinstance(username, str)
        or state not in ("pending", "done", "failed")
        or isinstance(at, bool)
        or not isinstance(at, int)
    ):
        return None
    # The key is derived from (node, kind, name): a row whose key does not match its body was not
    # written by this module (a hand-edited or restored database) and is never executed.
    if (
        data.get("kind") != parsed[1]
        or USER_NAME_RE.match(username) is None
        or _command_key(parsed[0], parsed[1], username) != key
    ):
        return None
    done_at = data.get("done_at")
    return Command(
        key=key,
        node_id=parsed[0],
        kind=parsed[1],
        username=username,
        state=str(state),
        at=at,
        by=str(data.get("by", "")),
        message=str(data.get("message", "")),
        done_at=done_at if isinstance(done_at, int) and not isinstance(done_at, bool) else None,
    )


async def _put_command(session: AsyncSession, command: Command, *, now: int) -> None:
    value: dict[str, object] = {
        "kind": command.kind,
        "username": command.username,
        "state": command.state,
        "at": command.at,
        "by": command.by,
    }
    if command.message:
        value["message"] = command.message
    if command.done_at is not None:
        value["done_at"] = command.done_at
    stmt = sqlite_insert(Setting).values(
        key=command.key,
        value_json=json.dumps(value, separators=(",", ":"), sort_keys=True),
        value_enc=None,
        updated_at=now,
        updated_by=command.by or "cli",
    )
    await session.execute(
        stmt.on_conflict_do_update(
            index_elements=[Setting.key],
            set_={
                "value_json": stmt.excluded.value_json,
                "value_enc": None,
                "updated_at": stmt.excluded.updated_at,
                "updated_by": stmt.excluded.updated_by,
            },
        )
    )


async def list_commands(session: AsyncSession, node_id: int | None = None) -> list[Command]:
    """All stored commands (optionally of one node), oldest first."""
    prefix = COMMAND_PREFIX if node_id is None else f"{COMMAND_PREFIX}{node_id}."
    rows = (
        await session.execute(
            select(Setting.key, Setting.value_json).where(
                Setting.key.startswith(prefix, autoescape=True)
            )
        )
    ).all()
    found = [c for key, raw in rows if (c := _decode(key, raw)) is not None]
    return sorted(found, key=lambda c: (c.at, c.key))


# ---------------------------------------------------------------------------
# Requests (web side)
# ---------------------------------------------------------------------------


def _check_name(username: object) -> str:
    if not isinstance(username, str) or USER_NAME_RE.match(username) is None:
        raise ValidationError("Имя пользователя не поддерживается панелью", "username")
    if username == PROBE_USERNAME:
        raise ValidationError("Служебный пользователь _probe не трогаем", "username")
    return username


async def _node(session: AsyncSession, node_id: int) -> Node:
    row: Node | None = None
    if is_row_id(node_id):
        stmt = select(Node).where(Node.id == node_id).execution_options(populate_existing=True)
        row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise NotFound("Нода не найдена")
    if row.status == NodeStatus.REMOVED.value:
        raise Conflict("Нода удалена из реестра")
    return row


async def _enqueue(
    session: AsyncSession, node: Node, kind: str, username: str, *, actor: str, now: int
) -> tuple[Command, bool]:
    key = _command_key(node.id, kind, username)
    current = _decode(
        key, await session.scalar(select(Setting.value_json).where(Setting.key == key))
    )
    if current is not None and current.state == "pending" and now - current.at <= COMMAND_TTL_S:
        return current, False  # idempotent: one pending command per (node, kind, name)
    command = Command(
        key=key, node_id=node.id, kind=kind, username=username, state="pending", at=now, by=actor
    )
    await _put_command(session, command, now=now)
    return command, True


async def request_accept(
    session: AsyncSession, node_id: int, username: str, *, actor: str, clock: Clock | None = None
) -> Command:
    """Queue "accept ``username`` from node ``node_id`` into the panel" (see the module doc).

    Refused when the name is not a valid telemt name, is ``_probe``, or the panel already has a
    live or deleted user of that name (a tombstone's name is never reused). Idempotent while a
    request is pending. Writes the audit row ``node.unknown_accept_requested``; the caller commits.
    """
    now = now_ts(clock)
    name = _check_name(username)
    node = await _node(session, node_id)
    existing = await session.scalar(select(User.status).where(User.username == name))
    if existing == UserStatus.DELETED.value:
        raise Conflict("Пользователь удалён в панели, его имя больше не используется", "username")
    if existing is not None:
        raise Conflict("Пользователь с таким именем уже есть в панели", "username")
    command, created = await _enqueue(session, node, KIND_ACCEPT, name, actor=actor, now=now)
    if created:
        await audit.record(
            session,
            actor=actor,
            action="node.unknown_accept_requested",
            entity_type="node",
            entity_id=node.id,
            summary=f"Запрошено принятие пользователя {name} с ноды {node.name}",
            diff={"username": name},
            now=now,
        )
    return command


async def request_accept_many(
    session: AsyncSession,
    node_id: int,
    usernames: list[str],
    *,
    actor: str,
    clock: Clock | None = None,
) -> tuple[list[Command], list[tuple[str, str]]]:
    """Bulk helper: queue several accepts; returns ``(queued, [(name, refusal text)])``.

    One bad name never blocks the others. At most :data:`MAX_BULK` names.
    """
    if len(usernames) > MAX_BULK:
        raise ValidationError(f"Не больше {MAX_BULK} пользователей за раз", "usernames")
    queued: list[Command] = []
    refused: list[tuple[str, str]] = []
    for name in dict.fromkeys(usernames):
        try:
            queued.append(await request_accept(session, node_id, name, actor=actor, clock=clock))
        except (ValidationError, Conflict) as exc:
            refused.append((str(name)[:64], exc.message))
    return queued, refused


async def request_delete(
    session: AsyncSession,
    node_id: int,
    username: str,
    *,
    confirm: str,
    actor: str,
    clock: Clock | None = None,
) -> Command:
    """Queue "delete ``username`` from node ``node_id``" (manual only, see the module doc).

    ``confirm`` is the confirmation token: it must be exactly the user name. A name the panel holds
    as a *live* user is refused (it is not unknown; delete it through the panel). The node must be
    ``managed`` and not paused at request time (the worker checks again). Audited.
    """
    now = now_ts(clock)
    name = _check_name(username)
    if confirm != name:
        raise ValidationError("Подтверждение не совпадает с именем пользователя", "confirm")
    node = await _node(session, node_id)
    problem = await _delete_blocker(session, node)
    if problem is not None:
        raise Conflict(problem)
    status = await session.scalar(select(User.status).where(User.username == name))
    if status is not None and status != UserStatus.DELETED.value:
        raise Conflict("Пользователь есть в панели: удаляйте его через панель", "username")
    command, created = await _enqueue(session, node, KIND_DELETE, name, actor=actor, now=now)
    if created:
        await audit.record(
            session,
            actor=actor,
            action="node.unknown_delete_requested",
            entity_type="node",
            entity_id=node.id,
            summary=f"Запрошено удаление пользователя {name} с ноды {node.name}",
            diff={"username": name, "confirmed": True},
            now=now,
        )
    return command


async def _delete_blocker(session: AsyncSession, node: Node) -> str | None:
    """Why a manual delete must not go out now (the same gate as every node mutation)."""
    if node.mode != NodeMode.MANAGED.value:
        return "Нода в режиме наблюдения: панель ничего на неё не отправляет"
    if node.status != NodeStatus.ACTIVE.value:
        return "Нода сейчас не опрашивается"
    if node.sync_paused:
        return "Синхронизация этой ноды на паузе"
    gate = await load_gate(session)
    if gate.safe_mode:
        return "Включён безопасный режим после восстановления"
    if gate.global_paused:
        return "Включена общая пауза синхронизации"
    return None


# ---------------------------------------------------------------------------
# The unknown list (read side)
# ---------------------------------------------------------------------------


async def list_unknown(session: AsyncSession, node_id: int) -> UnknownList:
    """The unknown users of a node from the worker's observe summary (read-only).

    The summary keeps up to 20 names per class and the total count, so ``unlisted`` is what is not
    named. A name the panel has a live user for is already handled (accepted) and is not listed.
    """
    entry = (await load_observe_entries(session, [node_id])).get(node_id)
    summary = None if entry is None else entry.summary
    if summary is None:
        return UnknownList(node_id, None, (), 0)
    names = summary.samples.get(_UNKNOWN_CLASS, ())
    status_rows = (
        await session.execute(select(User.username, User.status).where(User.username.in_(names)))
    ).all()
    statuses = {str(row[0]): str(row[1]) for row in status_rows}
    commands = {(c.kind, c.username): c for c in await list_commands(session, node_id)}
    shown: list[UnknownEntry] = []
    handled = 0
    for name in names:
        status = statuses.get(name)
        if status is not None and status != UserStatus.DELETED.value:
            handled += 1
            continue
        latest = max(
            (c for c in (commands.get((k, name)) for k in _KINDS) if c is not None),
            key=lambda c: c.at,
            default=None,
        )
        shown.append(
            UnknownEntry(
                username=name,
                reason="deleted_in_panel" if status is not None else "not_in_panel",
                acceptable=USER_NAME_RE.match(name) is not None and name != PROBE_USERNAME,
                command=latest,
            )
        )
    total = max(summary.counts.get(_UNKNOWN_CLASS, 0), summary.unknown_users)
    unlisted = max(total - len(names), 0)
    return UnknownList(node_id, summary.at, tuple(shown), unlisted)


# ---------------------------------------------------------------------------
# Execution (worker side)
# ---------------------------------------------------------------------------


class ClientLeaser(Protocol):
    """The part of :class:`~mtpanel.worker.clients.NodeClientPool` used here."""

    def lease(self, node: Node) -> AbstractAsyncContextManager[TelemtClient]: ...


async def accept_from_node(
    session: AsyncSession,
    node: Node,
    *,
    username: str,
    secret: str,
    enabled: bool,
    expires_at: int | None,
    actor: str,
    now: int,
) -> User | None:
    """Create the panel user for an accepted name (the DB half of an accept).

    ``None`` when the panel already has a live user of that name (nothing to do). Raises
    :class:`~mtpanel.domain.errors.Conflict` for a tombstone name or a secret another user holds.
    The caller commits.
    """
    existing = (
        await session.execute(select(User.id, User.status).where(User.username == username))
    ).first()
    if existing is not None:
        if existing.status == UserStatus.DELETED.value:
            raise Conflict("Пользователь удалён в панели, его имя больше не используется")
        return None
    holder = await session.scalar(select(User.username).where(User.secret == secret.lower()))
    if holder is not None:
        raise Conflict("Такой секрет уже есть у другого пользователя панели")
    plan = (await ensure_system_plans(session, now=now))["import"]
    user = User(
        username=username,
        display_name=username,
        is_system=False,
        status=UserStatus.ACTIVE.value if enabled else UserStatus.DISABLED.value,
        disabled_reason=None if enabled else DisabledReason.ADMIN.value,
        plan_id=plan.id,
        secret=secret.lower(),
        expires_at=expires_at,
        expiry_nonstandard=expires_at is not None and not is_standard_expiry(expires_at),
        rev=1,
        notify_email=True,
        notify_telegram=True,
        notes=f"Принят с ноды {node.name}",
        created_at=now,
        updated_at=now,
    )
    session.add(user)
    await session.flush()
    session.add(
        SubscriptionPeriod(
            user_id=user.id,
            prev_plan_id=None,
            new_plan_id=plan.id,
            prev_expires_at=None,
            new_expires_at=expires_at,
            base_date=expiry_date(now).isoformat(),
            source=PeriodSource.NODE_ACCEPT.value,
            comment=f"Принят с ноды {node.name}",
            created_at=now,
            created_by=actor,
        )
    )
    await ensure_node_user_states(session, user_ids=[user.id])
    await audit.record(
        session,
        actor=actor,
        action="user.accept_from_node",
        entity_type="user",
        entity_id=user.id,
        summary=f"Пользователь {username} принят в панель с ноды {node.name}",
        diff={
            "username": username,
            "node_id": node.id,
            "enabled": enabled,
            "expires_at": expires_at,
            "secret_fp": secret_fingerprint(secret),
        },
        now=now,
    )
    return user


async def _finish(
    sm: async_sessionmaker[AsyncSession], command: Command, state: str, message: str, now: int
) -> CommandOutcome:
    async with write_tx(sm) as session:
        await _put_command(
            session,
            Command(
                key=command.key,
                node_id=command.node_id,
                kind=command.kind,
                username=command.username,
                state=state,
                at=command.at,
                by=command.by,
                message=message,
                done_at=now,
            ),
            now=now,
        )
    return CommandOutcome(command.node_id, command.kind, command.username, state, message)


async def _run_accept(
    sm: async_sessionmaker[AsyncSession], pool: ClientLeaser, command: Command, now: int
) -> CommandOutcome:
    async with read_session(sm) as session:
        node = await session.get(Node, command.node_id)
        if node is not None:
            session.expunge(node)
    if node is None or node.status == NodeStatus.REMOVED.value:
        return await _finish(sm, command, "failed", "Нода не найдена", now)
    try:
        async with pool.lease(node) as client:
            reply = await client.user(command.username)
    except TelemtError:
        return await _finish(sm, command, "failed", "Нода не ответила, повторите позже", now)
    except Exception as exc:  # NodeCredentialError and anything unexpected: never the text
        _log.warning("accept %s: %s", command.node_id, type(exc).__name__)
        return await _finish(sm, command, "failed", "Нода недоступна, повторите позже", now)
    if reply is None:
        return await _finish(sm, command, "failed", "Такого пользователя уже нет на ноде", now)
    info = reply.data
    secret = info.observed_secret(node.tls_domain)
    if secret is None:
        return await _finish(sm, command, "failed", MSG_UNREADABLE, now)
    try:
        async with write_tx(sm) as session:
            fresh = await session.get(Node, command.node_id)
            if fresh is None:
                return await _finish(sm, command, "failed", "Нода не найдена", now)
            created = await accept_from_node(
                session,
                fresh,
                username=command.username,
                secret=secret,
                enabled=info.enabled,
                expires_at=info.expires_at,
                actor=command.by or "cli",
                now=now,
            )
    except Conflict as exc:
        return await _finish(sm, command, "failed", exc.message, now)
    message = "Пользователь принят в панель" if created is not None else "Пользователь уже в панели"
    return await _finish(sm, command, "done", message, now)


async def _run_delete(
    sm: async_sessionmaker[AsyncSession],
    pool: ClientLeaser,
    command: Command,
    now: int,
    clock_suspended: Callable[[AsyncSession, int], Awaitable[bool]] | None,
) -> CommandOutcome:
    async with read_session(sm) as session:
        node = await session.get(Node, command.node_id)
        if node is not None:
            session.expunge(node)
        problem = None if node is None else await _delete_blocker(session, node)
        status = await session.scalar(select(User.status).where(User.username == command.username))
        suspended = (
            False
            if clock_suspended is None or node is None
            else await clock_suspended(session, now)
        )
    if node is None or node.status == NodeStatus.REMOVED.value:
        return await _finish(sm, command, "failed", "Нода не найдена", now)
    if problem is not None:
        return await _finish(sm, command, "failed", problem, now)
    if suspended:
        return await _finish(sm, command, "failed", "Часы панели расходятся с нодами", now)
    if status is not None and status != UserStatus.DELETED.value:
        return await _finish(
            sm, command, "failed", "Пользователь появился в панели: удаляйте его через панель", now
        )
    try:
        async with pool.lease(node) as client:
            await client.delete_user(command.username)  # 404 is fine: it is gone
    except TelemtError:
        return await _finish(sm, command, "failed", "Нода отказала или не ответила", now)
    except Exception as exc:
        _log.warning("delete %s: %s", command.node_id, type(exc).__name__)
        return await _finish(sm, command, "failed", "Нода недоступна, повторите позже", now)
    async with write_tx(sm) as session:
        await audit.record(
            session,
            actor=command.by or "cli",
            action="node.unknown_delete",
            entity_type="node",
            entity_id=node.id,
            summary=f"Пользователь {command.username} удалён с ноды {node.name} вручную",
            diff={"username": command.username, "confirmed": True},
            now=now,
        )
    return await _finish(sm, command, "done", "Пользователь удалён с ноды", now)


async def execute_commands(
    sm: async_sessionmaker[AsyncSession],
    pool: ClientLeaser,
    clock: Clock,
    *,
    clock_suspended: Callable[[AsyncSession, int], Awaitable[bool]] | None = None,
) -> list[CommandOutcome]:
    """Run the pending commands (oldest first, at most :data:`MAX_PER_STEP`); worker side.

    ``clock_suspended(session, now)`` answers the panel clock guard (pass
    ``SyncRuntime.expiry_suspended``); a delete is refused while it trips. Finished commands older
    than :data:`KEEP_RESULT_S` are removed. Never raises for a failing node: the outcome is the
    command's recorded state.
    """
    now = clock.now()
    async with read_session(sm) as session:
        commands = await list_commands(session)
    outcomes: list[CommandOutcome] = []
    stale = [
        c.key
        for c in commands
        if c.state != "pending" and now - (c.done_at or c.at) > KEEP_RESULT_S
    ]
    if stale:
        async with write_tx(sm) as session:
            await session.execute(delete(Setting).where(Setting.key.in_(stale)))
    for command in [c for c in commands if c.state == "pending"][:MAX_PER_STEP]:
        if now - command.at > COMMAND_TTL_S:
            outcomes.append(await _finish(sm, command, "failed", "Запрос устарел, повторите", now))
        elif command.kind == KIND_ACCEPT:
            outcomes.append(await _run_accept(sm, pool, command, now))
        else:
            outcomes.append(await _run_delete(sm, pool, command, now, clock_suspended))
    return outcomes
