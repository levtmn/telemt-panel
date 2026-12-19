"""Panel-database side of the node provisioning flows (design 10.1, 10.4, 12.2).

Everything here is DB-only (no SSH, no telemt API, no network): the web screens, the CLI and the
job handlers of :mod:`mtpanel.provision_flows` share it. Functions take an ``AsyncSession`` first
and never commit (the caller owns ``write_tx``).

What lives here
---------------
* **The action table** (:data:`ACTION_RULES`, :func:`check_action`, :func:`allowed_actions`): which
  node statuses and layouts each provisioning action is allowed in. The web routes enforce it on
  the server, the handlers enforce it again before they act (a hidden button is not a gate).
* **Status transitions** (:func:`set_status`), maintenance window (:func:`set_maintenance`), the
  retirement of a removed node's entry points (:func:`retire_entry_points`).
* **SSH material** (:func:`ensure_ssh_key`, :func:`assign_ssh_key`, :func:`pin_host_key`): the
  panel's ed25519 key (private half sealed with the master key) and the admin-pasted host key.
  The pin is never learned from the network; replacing a pin is an explicit, audited ``repin``.
* **Enqueue wrappers** (``enqueue_*``): validate the preconditions that a human can fix (no pinned
  host key, no pinned version, wrong status), write the audit row and put the job in the queue.
* **Config preview** (:func:`preview_config`): the rendered ``telemt.toml`` with secrets masked and
  a diff against the last applied one (kept masked in ``settings``), plus the sha a confirmation
  has to carry so that a stale diff cannot be confirmed.
* **API key rotation** (:func:`begin_rotation`): new header into ``api_auth_enc`` (the old one moves
  to ``api_auth_prev_enc``); refused while a previous rotation is not finished, because a second
  rotation would overwrite the only key the node still accepts.
* **Adoption** (:func:`adoption_prefill`, :func:`store_adoption`, :func:`apply_adoption`): a pure
  reader of a legacy ``telemt.toml`` and the form step that copies the values into the node row.

Nothing in this module logs, and no audit row, exception text or return value ever holds a secret
(``api_auth``, the SSH private key, user secrets, config text).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import tomllib
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

import asyncssh
from sqlalchemy import select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.enums import JobKind, NodeLayout, NodeStatus
from mtpanel.db.models import EntryPoint, Job, Node, Setting, SshKey
from mtpanel.domain import audit
from mtpanel.domain import entry_points as ep_domain
from mtpanel.domain import jobs as jobs_domain
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, is_row_id
from mtpanel.domain.node_render import (
    MirrorLike,
    NodeLike,
    RenderError,
    diff_config,
    mask_config,
    render_node_config,
)
from mtpanel.ssh.errors import HostKeyNotPinned
from mtpanel.ssh.hostkey import parse_pinned_host_keys
from mtpanel.ssh.keys import ssh_key_context

__all__ = [
    "ACTION_RULES",
    "ADOPTION_KEY_PREFIX",
    "CONFIRM_KEY_PREFIX",
    "DEFAULT_CANARY_MIN",
    "MAINTENANCE_S",
    "RENDERED_KEY_PREFIX",
    "SETTING_CANARY",
    "SETTING_PINNED",
    "ActionRefused",
    "ActionRule",
    "AdoptionPrefill",
    "ConfigPreview",
    "NodeAction",
    "active_jobs",
    "adoption_prefill",
    "allowed_actions",
    "apply_adoption",
    "assign_ssh_key",
    "begin_rotation",
    "canary_wait_min",
    "check_action",
    "config_diff_sha",
    "confirm_setting_key",
    "confirm_unlisted_release",
    "enqueue_check",
    "enqueue_config",
    "enqueue_firewall",
    "enqueue_install",
    "enqueue_pause",
    "enqueue_release_fetch",
    "enqueue_remove",
    "enqueue_resume",
    "ensure_ssh_key",
    "firewall_blockers",
    "get_json_setting",
    "load_adoption",
    "load_rendered",
    "mirror_ips_of",
    "parse_version",
    "pin_host_key",
    "pinned_version",
    "preview_config",
    "put_json_setting",
    "retire_entry_points",
    "set_maintenance",
    "set_pinned_version",
    "set_status",
    "store_adoption",
    "store_check",
    "store_rendered",
    "version_lt",
]

SETTING_PINNED: Final = "telemt.pinned_version"
SETTING_CANARY: Final = "upgrade.canary_wait_min"
DEFAULT_CANARY_MIN: Final = 5
#: ``maintenance_until = now + MAINTENANCE_S`` while a flow restarts telemt (design 10.4).
MAINTENANCE_S: Final = 600
RENDERED_KEY_PREFIX: Final = "node.rendered."
ADOPTION_KEY_PREFIX: Final = "node.adoption."
CONFIRM_KEY_PREFIX: Final = "telemt.release_confirm."
SSH_KEY_NAME: Final = "panel"
SSH_KEY_COMMENT: Final = "mtpanel@control"

_VERSION_RE: Final = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", re.ASCII)
_SHA_RE: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ARCHES: Final = ("x86_64", "aarch64")
_MSS_RE: Final = re.compile(r"[A-Za-z0-9._-]{1,32}")
_DENY_RE: Final = re.compile(r"\b(?:DENY|REJECT|DROP)\b", re.IGNORECASE)

# ---------------------------------------------------------------------------
# The action table
# ---------------------------------------------------------------------------


class NodeAction(StrEnum):
    """What the admin can ask for on a node (one per job kind they start)."""

    CHECK = "check"
    INSTALL = "install"
    UPGRADE = "upgrade"
    CONFIG = "config"
    FIREWALL = "firewall"
    PAUSE = "pause"
    RESUME = "resume"
    REMOVE = "remove"
    ROTATE_AUTH = "rotate_auth"


_ALL_LIVE = frozenset(
    s.value for s in NodeStatus if s is not NodeStatus.REMOVED
)  # new provisioning active paused error
_MANAGED = frozenset({NodeLayout.MANAGED.value})
_ANY_LAYOUT = frozenset(layout.value for layout in NodeLayout)


@dataclass(frozen=True, slots=True)
class ActionRule:
    """Where an action is allowed: statuses, layouts, its Russian name and the job kind."""

    kind: str
    statuses: frozenset[str]
    layouts: frozenset[str]
    label_ru: str


ACTION_RULES: Final[Mapping[NodeAction, ActionRule]] = {
    NodeAction.CHECK: ActionRule(JobKind.NODE_CHECK.value, _ALL_LIVE, _ANY_LAYOUT, "Проверить"),
    # ``active`` + ``legacy`` is the adoption of a node that already works (design 12.2);
    # ``provisioning`` lets a stuck install be started again (the dedup key stops a second run).
    NodeAction.INSTALL: ActionRule(
        JobKind.NODE_INSTALL.value,
        frozenset({"new", "error", "provisioning", "active"}),
        _ANY_LAYOUT,
        "Установить",
    ),
    NodeAction.UPGRADE: ActionRule(
        JobKind.NODE_UPGRADE.value, frozenset({"active"}), _MANAGED, "Обновить telemt"
    ),
    NodeAction.CONFIG: ActionRule(
        JobKind.NODE_CONFIG.value, frozenset({"active"}), _MANAGED, "Обновить конфигурацию"
    ),
    NodeAction.FIREWALL: ActionRule(
        JobKind.NODE_FIREWALL.value, frozenset({"active"}), _MANAGED, "Применить файрвол"
    ),
    NodeAction.PAUSE: ActionRule(
        JobKind.NODE_PAUSE.value, frozenset({"active", "error"}), _MANAGED, "Пауза"
    ),
    NodeAction.RESUME: ActionRule(
        JobKind.NODE_RESUME.value, frozenset({"paused"}), _MANAGED, "Возобновить"
    ),
    NodeAction.REMOVE: ActionRule(
        JobKind.NODE_REMOVE.value,
        frozenset({"new", "error", "paused", "active"}),
        _ANY_LAYOUT,
        "Удалить",
    ),
    NodeAction.ROTATE_AUTH: ActionRule(
        JobKind.NODE_ROTATE_AUTH.value, frozenset({"active"}), _MANAGED, "Ротация ключа API"
    ),
}

_STATUS_RU: Final = {
    "new": "ещё не установлена",
    "provisioning": "идёт установка",
    "active": "работает",
    "paused": "на паузе",
    "error": "в ошибке",
    "removed": "удалена из реестра",
}


class ActionRefused(Conflict):
    """The action is not allowed in the node's current status or layout (UI: 409)."""


def check_action(action: NodeAction, status: str, layout: str) -> None:
    """Raise :class:`ActionRefused` unless ``action`` is fits a node in ``status``/``layout``."""
    rule = ACTION_RULES[action]
    if status not in rule.statuses:
        raise ActionRefused(
            f"Действие «{rule.label_ru}» недоступно: нода {_STATUS_RU.get(status, status)}."
        )
    if layout not in rule.layouts:
        raise ActionRefused(
            f"Действие «{rule.label_ru}» недоступно: telemt на этой ноде установлен не панелью."
        )


def allowed_actions(status: str, layout: str) -> tuple[NodeAction, ...]:
    """The actions the card may offer for a node in ``status``/``layout`` (table-driven)."""
    out: list[NodeAction] = []
    for action, rule in ACTION_RULES.items():
        if action is NodeAction.UPGRADE:
            continue  # started from the "Обновления" screen as a rollout
        if status not in rule.statuses or layout not in rule.layouts:
            continue
        if action is NodeAction.INSTALL and status == "active" and layout != "legacy":
            continue  # a running managed node is not reinstalled; only a legacy one is adopted
        out.append(action)
    return tuple(out)


# ---------------------------------------------------------------------------
# Versions and small pure helpers
# ---------------------------------------------------------------------------


def parse_version(text: object) -> tuple[int, int, int] | None:
    """``'1.2.3'`` -> ``(1, 2, 3)``; ``None`` for anything else."""
    if not isinstance(text, str) or not _VERSION_RE.fullmatch(text):
        return None
    a, b, c = text.split(".")
    return int(a), int(b), int(c)


def version_lt(left: str | None, right: str | None) -> bool:
    """True when both parse and ``left < right``; an unparsable side is never "lower"."""
    a, b = parse_version(left), parse_version(right)
    return a is not None and b is not None and a < b


def config_diff_sha(root_sha: str, diff_text: str) -> str:
    """The confirmation token of a config change: sha of the new config and of the shown diff."""
    return hashlib.sha256(f"{root_sha}\n{diff_text}".encode()).hexdigest()


def firewall_blockers(facts: Mapping[str, Any], ports: Collection[int]) -> list[int]:
    """The ports of ``ports`` that an ACTIVE ufw/firewalld does not allow (sorted).

    ``facts`` is the ``firewall`` object of the helper's ``facts``: per tool ``installed``,
    ``active`` and the rule lines that mention 443/8443. A firewall that is not active blocks
    nothing. An active one blocks a port unless one of its rule lines names the port without
    ``DENY``/``REJECT``/``DROP``. Unknown or malformed input counts as "not active" (the helper
    is the only producer; the install refuses only on positive evidence).
    """
    blocked: set[int] = set()
    for tool in ("ufw", "firewalld"):
        entry = facts.get(tool)
        if not isinstance(entry, Mapping) or entry.get("active") is not True:
            continue
        raw_rules = entry.get("rules")
        rules = [r for r in raw_rules if isinstance(r, str)] if isinstance(raw_rules, list) else []
        for port in ports:
            pattern = re.compile(rf"(?<![0-9]){int(port)}(?![0-9])")
            lines = [r for r in rules if pattern.search(r)]
            if not any(_DENY_RE.search(line) is None for line in lines):
                blocked.add(int(port))
    return sorted(blocked)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


async def get_json_setting(session: AsyncSession, key: str) -> Any:
    """The decoded JSON of ``settings[key]``; ``None`` when missing or not JSON."""
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == key))
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


async def put_json_setting(
    session: AsyncSession, key: str, value: object, *, now: int, actor: str
) -> None:
    """Upsert ``settings[key]`` as compact JSON (no audit row: callers audit what matters)."""
    statement = sqlite_insert(Setting).values(
        key=key,
        value_json=json.dumps(value, separators=(",", ":"), sort_keys=True),
        value_enc=None,
        updated_at=now,
        updated_by=actor,
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[Setting.key],
            set_={
                "value_json": statement.excluded.value_json,
                "value_enc": None,
                "updated_at": statement.excluded.updated_at,
                "updated_by": statement.excluded.updated_by,
            },
        )
    )


async def pinned_version(session: AsyncSession) -> str | None:
    """``settings.telemt.pinned_version`` when it is a valid version, else ``None``."""
    value = await get_json_setting(session, SETTING_PINNED)
    return value if parse_version(value) is not None else None


async def canary_wait_min(session: AsyncSession) -> int:
    """``settings.upgrade.canary_wait_min`` (0..60, default 5)."""
    value = await get_json_setting(session, SETTING_CANARY)
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 60:
        return value
    return DEFAULT_CANARY_MIN


async def set_pinned_version(
    session: AsyncSession, version: str, *, actor: str, now: int, reason: str
) -> None:
    """Write the pinned version and an audit row (``reason``: ``rollout`` or ``admin``)."""
    if parse_version(version) is None:
        raise ValidationError("Версия telemt: три числа через точку, например 3.5.11", "version")
    old = await pinned_version(session)
    await put_json_setting(session, SETTING_PINNED, version, now=now, actor=actor)
    await audit.record(
        session,
        actor=actor,
        action="release.pin",
        entity_type="release",
        summary=f"Закреплена версия telemt {version}",
        diff={"from": old, "to": version, "reason": reason},
        now=now,
    )


# ---------------------------------------------------------------------------
# Node rows
# ---------------------------------------------------------------------------


async def _load(session: AsyncSession, node_id: int) -> Node:
    node = (
        (
            await session.execute(
                select(Node).where(Node.id == node_id).execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if is_row_id(node_id)
        else None
    )
    if node is None:
        raise NotFound("Нода не найдена")
    return node


async def set_status(
    session: AsyncSession,
    node_id: int,
    status: str,
    *,
    actor: str,
    now: int,
    expect: Collection[str] | None = None,
    reason: str | None = None,
) -> bool:
    """Move a node to ``status``; ``False`` (no write) when already there or not in ``expect``.

    ``expect`` is the set of statuses the move may start from (a compare-and-set against a node
    that changed under the flow). Entering ``paused`` stamps ``paused_at``; entering ``active``
    resets the failure streak and the stored poll error (a long outage must not flip the node back
    to ``error`` on the first poll). One audit row per change; ``reason`` is a short English code.
    """
    node = await _load(session, node_id)
    if node.status == status or (expect is not None and node.status not in expect):
        return False
    old = node.status
    node.status = status
    node.updated_at = now
    if status == NodeStatus.PAUSED.value:
        node.paused_at = now
    elif old == NodeStatus.PAUSED.value:
        node.paused_at = None
    if status == NodeStatus.ACTIVE.value:
        node.fast_fail_streak = 0
        node.last_poll_error = None
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.status",
        entity_type="node",
        entity_id=node.id,
        summary=f"Нода {node.name}: статус {old} → {status}",
        diff={"from": old, "to": status, "reason": reason},
        now=now,
    )
    return True


async def set_maintenance(
    session: AsyncSession, node_id: int, until: int | None, *, now: int
) -> None:
    """``nodes.maintenance_until = until`` (``None`` clears it)."""
    await session.execute(
        update(Node).where(Node.id == node_id).values(maintenance_until=until, updated_at=now)
    )


async def store_check(
    session: AsyncSession,
    node_id: int,
    *,
    facts_json: str,
    helper_version: str,
    now: int,
) -> None:
    """Store the helper facts of a ``node.check`` (``facts_json`` is already free of secrets)."""
    await session.execute(
        update(Node)
        .where(Node.id == node_id)
        .values(facts_json=facts_json, helper_version=helper_version[:32], updated_at=now)
    )


async def retire_entry_points(session: AsyncSession, node_id: int, *, actor: str, now: int) -> int:
    """Give every live entry point of the node ``retired_at`` (it leaves links and probes)."""
    rows = (
        (
            await session.execute(
                select(EntryPoint.id).where(
                    EntryPoint.node_id == node_id, EntryPoint.retired_at.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    clock = _At(now)
    for entry_id in rows:
        await ep_domain.retire_entry_point(session, entry_id, actor=actor, clock=clock)
    return len(rows)


class _At:
    """A clock frozen at one instant (domain functions take a ``Clock``)."""

    def __init__(self, now: int) -> None:
        self._now = now

    def now(self) -> int:
        return self._now


# ---------------------------------------------------------------------------
# Rendered-config memory (masked: the diff base of the UI; the web process never uses SSH)
# ---------------------------------------------------------------------------


async def store_rendered(
    session: AsyncSession,
    node_id: int,
    *,
    root_text: str,
    root_sha: str,
    mirror_ips: Sequence[str],
    now: int,
    actor: str,
) -> None:
    """Remember what was applied: the masked text, its sha and the mirror IPs (for the firewall)."""
    await put_json_setting(
        session,
        f"{RENDERED_KEY_PREFIX}{node_id}",
        {
            "masked": mask_config(root_text),
            "sha": root_sha,
            "mirror_ips": sorted(set(mirror_ips)),
            "at": now,
        },
        now=now,
        actor=actor,
    )
    await session.execute(
        update(Node).where(Node.id == node_id).values(rendered_config_sha=root_sha, rendered_at=now)
    )


async def load_rendered(session: AsyncSession, node_id: int) -> dict[str, Any] | None:
    """The record :func:`store_rendered` wrote, or ``None``."""
    value = await get_json_setting(session, f"{RENDERED_KEY_PREFIX}{node_id}")
    return value if isinstance(value, dict) else None


@dataclass(frozen=True, slots=True)
class ConfigPreview:
    """A rendered config (never the text itself): sha, masked diff and the confirmation token."""

    root_sha: str
    diff: str
    diff_sha: str
    changed: bool
    mirrors_changed: bool
    mirror_ips: tuple[str, ...]


async def _mirrors(session: AsyncSession, node_id: int) -> list[EntryPoint]:
    rows = await session.execute(
        select(EntryPoint)
        .where(
            EntryPoint.node_id == node_id,
            EntryPoint.kind == "mirror",
            EntryPoint.retired_at.is_(None),
        )
        .order_by(EntryPoint.id)
    )
    return list(rows.scalars())


def mirror_ips_of(mirrors: Sequence[MirrorLike]) -> tuple[str, ...]:
    """The normalized, sorted mirror source IPs of the live mirror entry points."""
    return tuple(
        sorted(
            {
                m.mirror_source_ip
                for m in mirrors
                if m.retired_at is None and m.kind == "mirror" and m.mirror_source_ip
            }
        )
    )


async def preview_config(
    session: AsyncSession, node_id: int, *, box: SecretBox, settings: Settings
) -> ConfigPreview:
    """Render the node's config now and diff it (masked) against the last applied one.

    Raises :class:`ValidationError` when the config cannot be rendered safely (the text names the
    problem, never a value) and :class:`Conflict` when the node has no API key yet.
    """
    node = await _load(session, node_id)
    api_auth = await nodes_domain.get_api_auth(session, node_id, box=box)
    if not api_auth:
        raise Conflict("У ноды не задан ключ API: сначала сохраните его.")
    mirrors = await _mirrors(session, node_id)
    try:
        rendered = render_node_config(
            _node_like(node), mirrors, nodes_domain.panel_ip_for(node, settings), api_auth
        )
    except RenderError as exc:
        raise ValidationError(f"Конфигурацию нельзя собрать: {exc}") from None
    stored = await load_rendered(session, node_id)
    old_text = str(stored.get("masked", "")) if stored else ""
    diff = diff_config(old_text, rendered.root_toml, extra_secrets=(api_auth,))
    ips = mirror_ips_of(mirrors)
    old_ips = tuple(str(i) for i in stored.get("mirror_ips", ())) if stored else ()
    return ConfigPreview(
        root_sha=rendered.root_sha,
        diff=diff,
        diff_sha=config_diff_sha(rendered.root_sha, diff),
        changed=bool(stored is None or stored.get("sha") != rendered.root_sha),
        mirrors_changed=ips != old_ips,
        mirror_ips=ips,
    )


def _node_like(node: Node) -> NodeLike:
    return node  # a Node row satisfies the protocol (read-only attributes)


# ---------------------------------------------------------------------------
# SSH key and host key
# ---------------------------------------------------------------------------


async def ensure_ssh_key(session: AsyncSession, *, box: SecretBox, actor: str, now: int) -> SshKey:
    """The panel's active SSH key, generated (ed25519) on first use.

    The private half is sealed with the master key under ``ssh_keys.private_key:<id>``; only the
    PUBLIC half is ever shown. Audit: ``node.ssh_key_create`` (names the key, never its material).
    """
    existing = await session.scalar(
        select(SshKey).where(SshKey.retired_at.is_(None)).order_by(SshKey.id).limit(1)
    )
    if existing is not None:
        return existing
    key = asyncssh.generate_private_key("ssh-ed25519", comment=SSH_KEY_COMMENT)
    public = key.export_public_key().decode("ascii").strip()
    row = SshKey(
        name=SSH_KEY_NAME,
        public_key=public,
        private_key_enc=b"",
        created_at=now,
    )
    session.add(row)
    await session.flush()
    row.private_key_enc = box.seal(key.export_private_key(), ssh_key_context(row.id))
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.ssh_key_create",
        entity_type="ssh_key",
        entity_id=row.id,
        summary="Создан ключ SSH панели",
        diff={"name": row.name, "fingerprint": key.get_fingerprint()},
        now=now,
    )
    return row


async def assign_ssh_key(
    session: AsyncSession, node_id: int, key_id: int, *, actor: str, now: int
) -> None:
    """Point the node at ``key_id`` (an active key); audited; no-op when already assigned."""
    node = await _load(session, node_id)
    key = await session.get(SshKey, key_id)
    if key is None or key.retired_at is not None:
        raise NotFound("Ключ SSH не найден")
    if node.ssh_key_id == key_id:
        return
    node.ssh_key_id = key_id
    node.updated_at = now
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="node.ssh_key_assign",
        entity_type="node",
        entity_id=node.id,
        summary=f"Ноде {node.name} назначен ключ SSH панели",
        diff={"key_id": key_id},
        now=now,
    )


async def pin_host_key(
    session: AsyncSession,
    node_id: int,
    text: str,
    *,
    repin: bool,
    actor: str,
    now: int,
) -> list[str]:
    """Pin the node's SSH host key (pasted from the bootstrap output) and return its fingerprints.

    Never trust on first use: the key comes from the admin only. Replacing an existing pin is an
    explicit action (``repin=True``, «Перепривязать ключ») and is audited as ``node.host_key_repin``
    with the old and the new fingerprints (public values); a first pin is ``node.host_key_pin``.
    Without ``repin`` an existing pin is never overwritten (:class:`Conflict`).
    """
    node = await _load(session, node_id)
    if node.status == NodeStatus.REMOVED.value:
        raise Conflict("Нода удалена из реестра")
    try:
        pinned = parse_pinned_host_keys(text, host=node.awg_ip, port=node.ssh_port)
    except HostKeyNotPinned:
        raise ValidationError(
            "Отпечаток ключа хоста: одна или несколько строк вида «ssh-ed25519 AAAA…» "
            "из вывода bootstrap-скрипта.",
            "host_key",
        ) from None
    old_fp: list[str] = []
    had_pin = bool(node.ssh_host_key)
    if had_pin:
        if not repin:
            raise Conflict(
                "Ключ хоста уже закреплён. Чтобы заменить его (например, после переустановки "
                "системы), используйте «Перепривязать ключ».",
                "host_key",
            )
        try:
            old_fp = list(
                parse_pinned_host_keys(
                    node.ssh_host_key, host=node.awg_ip, port=node.ssh_port
                ).fingerprints
            )
        except HostKeyNotPinned:
            old_fp = []
    new_text = text.strip()
    node.ssh_host_key = new_text
    node.updated_at = now
    await session.flush()
    action = "node.host_key_repin" if had_pin else "node.host_key_pin"
    await audit.record(
        session,
        actor=actor,
        action=action,
        entity_type="node",
        entity_id=node.id,
        summary=(
            f"Перепривязан ключ хоста ноды {node.name}"
            if action == "node.host_key_repin"
            else f"Закреплён ключ хоста ноды {node.name}"
        ),
        diff={"old": old_fp, "new": list(pinned.fingerprints)},
        now=now,
    )
    return list(pinned.fingerprints)


# ---------------------------------------------------------------------------
# Adoption of a legacy node (design 12.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AdoptionPrefill:
    """Form values read from a legacy ``telemt.toml``; ``warnings`` are Russian, shown as hints.

    ``values`` holds only the keys that were found and valid: ``listen_port``,
    ``mirror_listen_port``, ``api_port``, ``tls_domain``, ``public_ipv4``, ``client_mss``,
    ``use_middle_proxy``, ``max_connections``. The ``auth_header`` is never read.
    """

    values: dict[str, Any] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()


def _table(data: Mapping[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _port_or_none(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        return None
    return value


def adoption_prefill(config_text: str) -> AdoptionPrefill:
    """Read the node-level settings of a legacy ``telemt.toml`` (pure; never reads secrets).

    Anything missing or unusable is left out and reported in ``warnings``; the admin fills it in.
    A text that is not TOML gives an empty result with one warning.
    """
    warnings: list[str] = []
    try:
        data = tomllib.loads(config_text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return AdoptionPrefill(
            {}, ("Конфигурацию ноды не удалось разобрать: заполните поля вручную.",)
        )
    values: dict[str, Any] = {}
    server = _table(data, "server")
    general = _table(data, "general")
    censorship = _table(data, "censorship")
    api = _table(server, "api")

    port = _port_or_none(server.get("port"))
    if port is not None:
        values["listen_port"] = port
    else:
        warnings.append("Порт прокси не найден в конфигурации: укажите его вручную.")

    listen = api.get("listen")
    if isinstance(listen, str) and ":" in listen:
        api_port = _port_or_none(_int_or_none(listen.rsplit(":", 1)[1]))
        if api_port is not None:
            values["api_port"] = api_port
    if "api_port" not in values:
        warnings.append("Порт API не найден в конфигурации: укажите его вручную.")

    domain = censorship.get("tls_domain")
    if isinstance(domain, str):
        try:
            values["tls_domain"] = nodes_domain.validate_hostname(
                domain.strip().lower(), field="tls_domain", label="TLS-домен"
            )
        except ValidationError:
            domain = None
    if "tls_domain" not in values:
        warnings.append("TLS-домен не найден или некорректен: укажите его вручную.")

    mss = server.get("client_mss")
    if isinstance(mss, str) and _MSS_RE.fullmatch(mss):
        values["client_mss"] = mss
    mp = general.get("use_middle_proxy")
    if isinstance(mp, bool):
        values["use_middle_proxy"] = mp
    max_conn = server.get("max_connections")
    if isinstance(max_conn, int) and not isinstance(max_conn, bool) and 1 <= max_conn <= 2**31 - 1:
        values["max_connections"] = max_conn

    listeners = server.get("listeners")
    for item in listeners if isinstance(listeners, list) else ():
        if not isinstance(item, dict):
            continue
        announce = item.get("announce")
        if "public_ipv4" not in values and isinstance(announce, str):
            try:
                ip = ipaddress.IPv4Address(announce.strip())
            except ValueError:
                ip = None
            if ip is not None and ip.is_global:
                values["public_ipv4"] = str(ip)
        mirror_port = _port_or_none(item.get("port"))
        if item.get("proxy_protocol") is True and mirror_port is not None:
            values.setdefault("mirror_listen_port", mirror_port)
    if "public_ipv4" not in values:
        warnings.append("Публичный IPv4 (announce) не найден: проверьте адрес ноды.")
    return AdoptionPrefill(values, tuple(warnings))


def _int_or_none(text: str) -> int | None:
    text = text.strip()
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 5 else None


async def store_adoption(
    session: AsyncSession, node_id: int, prefill: AdoptionPrefill, *, now: int, actor: str
) -> None:
    """Keep the prefill of a legacy node for the adoption form (no secrets inside)."""
    await put_json_setting(
        session,
        f"{ADOPTION_KEY_PREFIX}{node_id}",
        {"values": prefill.values, "warnings": list(prefill.warnings), "at": now},
        now=now,
        actor=actor,
    )


async def load_adoption(session: AsyncSession, node_id: int) -> AdoptionPrefill | None:
    """The stored prefill of a legacy node, or ``None`` (the check has not read it yet)."""
    value = await get_json_setting(session, f"{ADOPTION_KEY_PREFIX}{node_id}")
    if not isinstance(value, dict) or not isinstance(value.get("values"), dict):
        return None
    warnings = value.get("warnings")
    return AdoptionPrefill(
        dict(value["values"]),
        tuple(str(w) for w in warnings) if isinstance(warnings, list) else (),
    )


_ADOPTION_FIELDS: Final = (
    "public_ipv4",
    "tls_domain",
    "listen_port",
    "mirror_listen_port",
    "api_port",
    "client_mss",
    "use_middle_proxy",
    "max_connections",
)


async def apply_adoption(
    session: AsyncSession,
    node_id: int,
    form: Mapping[str, object],
    *,
    actor: str,
    now: int,
) -> list[str]:
    """Copy the (admin-confirmed) adoption values into the node row; returns the changed fields.

    Only a ``legacy`` node that is not removed; every value is validated like the registry does it.
    ``client_mss`` empty clears it. Raises :class:`ValidationError` (field named) or
    :class:`Conflict`.
    """
    node = await _load(session, node_id)
    if node.status == NodeStatus.REMOVED.value or node.layout != NodeLayout.LEGACY.value:
        raise Conflict("Принять можно только работающую ноду, установленную не панелью.")
    changes: dict[str, Any] = {}
    for name in _ADOPTION_FIELDS:
        if name not in form:
            continue
        raw = form[name]
        if name in ("listen_port", "mirror_listen_port", "api_port"):
            changes[name] = nodes_domain.validate_port(raw, field=name, label=name)
        elif name == "tls_domain":
            changes[name] = nodes_domain.validate_hostname(raw, field=name, label="TLS-домен")
        elif name == "public_ipv4":
            try:
                ip = ipaddress.IPv4Address(str(raw).strip())
            except ValueError:
                raise ValidationError("Публичный IPv4: некорректный адрес", name) from None
            if not ip.is_global:
                raise ValidationError("Публичный IPv4: нужен глобальный адрес", name)
            changes[name] = str(ip)
        elif name == "client_mss":
            text = str(raw or "").strip()
            if text and not _MSS_RE.fullmatch(text):
                raise ValidationError("MSS: буквы, цифры, «.», «_», «-»", name)
            changes[name] = text or None
        elif name == "use_middle_proxy":
            if not isinstance(raw, bool):
                raise ValidationError("Режим middle-proxy: да или нет", name)
            changes[name] = raw
        else:
            if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 2**31 - 1:
                raise ValidationError("Лимит соединений: целое от 1", name)
            changes[name] = raw
    ports = {
        "listen_port": changes.get("listen_port", node.listen_port),
        "mirror_listen_port": changes.get("mirror_listen_port", node.mirror_listen_port),
        "api_port": changes.get("api_port", node.api_port),
        "ssh_port": node.ssh_port,
    }
    if len(set(ports.values())) != len(ports):
        raise ValidationError("Порты прокси, зеркала, API и SSH должны различаться", "listen_port")
    changed = [k for k, v in changes.items() if getattr(node, k) != v]
    for key in changed:
        setattr(node, key, changes[key])
    if changed:
        node.updated_at = now
        await session.flush()
        await audit.record(
            session,
            actor=actor,
            action="node.adoption_fields",
            entity_type="node",
            entity_id=node.id,
            summary=f"Данные ноды {node.name} подставлены из её конфигурации",
            diff={k: changes[k] for k in changed},
            now=now,
        )
    return changed


# ---------------------------------------------------------------------------
# Enqueue wrappers
# ---------------------------------------------------------------------------


async def _prepare(
    session: AsyncSession, node_id: int, action: NodeAction, *, need_ssh: bool = True
) -> Node:
    node = await _load(session, node_id)
    check_action(action, node.status, node.layout)
    if need_ssh:
        if node.ssh_key_id is None:
            raise Conflict("Ноде не назначен ключ SSH панели: создайте ключ и выполните bootstrap.")
        if not node.ssh_host_key:
            raise Conflict(
                "Ключ хоста ноды не закреплён: вставьте отпечаток из вывода bootstrap-скрипта."
            )
    return node


async def _enqueue(
    session: AsyncSession,
    node: Node,
    action: NodeAction,
    payload: Mapping[str, Any],
    *,
    actor: str,
    now: int,
    summary: str,
    diff: Mapping[str, Any] | None = None,
    emergency: bool = False,
    max_attempts: int = 3,
) -> int:
    body = dict(payload)
    if emergency:
        body["emergency"] = True
    job_id = await jobs_domain.enqueue(
        session,
        ACTION_RULES[action].kind,
        body,
        node_id=node.id,
        dedup_key=f"node:{node.id}:{action.value}",
        created_by=actor,
        now=now,
        max_attempts=max_attempts,
    )
    await audit.record(
        session,
        actor=actor,
        action=f"node.{action.value}",
        entity_type="node",
        entity_id=node.id,
        summary=summary,
        diff={"job_id": job_id, **(dict(diff) if diff else {})},
        now=now,
    )
    return job_id


async def enqueue_check(session: AsyncSession, node_id: int, *, actor: str, now: int) -> int:
    """Queue a ``node.check`` (facts through the helper; read-only)."""
    node = await _prepare(session, node_id, NodeAction.CHECK)
    return await _enqueue(
        session,
        node,
        NodeAction.CHECK,
        {},
        actor=actor,
        now=now,
        summary=f"Запрошена проверка ноды {node.name}",
    )


async def enqueue_install(
    session: AsyncSession,
    node_id: int,
    *,
    box: SecretBox,
    actor: str,
    now: int,
    enable_users: bool = True,
) -> int:
    """Queue a ``node.install`` (or the adoption of a legacy node).

    Needs a pinned host key, an SSH key and a pinned telemt version. A managed node without an API
    key gets a random one (the install writes it into the node's config). An adoption must carry
    every user (``enable_users`` is forced on): a node would otherwise lose the users it serves.
    """
    node = await _prepare(session, node_id, NodeAction.INSTALL)
    version = await pinned_version(session)
    if version is None:
        raise Conflict("Версия telemt не закреплена: закрепите её на экране «Обновления».")
    adoption = node.layout == NodeLayout.LEGACY.value
    if node.status == NodeStatus.ACTIVE.value and not adoption:
        raise ActionRefused("Работающая нода, установленная панелью, не переустанавливается.")
    if adoption:
        enable_users = True
        if node.api_auth_enc is None:
            raise Conflict("У принимаемой ноды должен быть задан ключ API: сохраните его.")
    elif node.api_auth_enc is None:
        await nodes_domain.set_api_auth(
            session, node_id, secrets.token_urlsafe(32), box=box, actor=actor, clock=_At(now)
        )
    return await _enqueue(
        session,
        node,
        NodeAction.INSTALL,
        {"pinned_version": version, "enable_users": bool(enable_users)},
        actor=actor,
        now=now,
        summary=(
            f"Запущен приём ноды {node.name} под управление панели"
            if adoption
            else f"Запущена установка telemt на ноде {node.name}"
        ),
        diff={"version": version, "enable_users": bool(enable_users), "adoption": adoption},
    )


async def enqueue_config(
    session: AsyncSession,
    node_id: int,
    *,
    diff_sha: str,
    box: SecretBox,
    settings: Settings,
    actor: str,
    now: int,
) -> int:
    """Queue a ``node.config`` for exactly the diff the admin saw (``diff_sha``).

    The config is rendered again here; a different diff token means the node, its mirrors or
    the template changed since the preview and the confirmation is refused (:class:`Conflict`).
    """
    node = await _prepare(session, node_id, NodeAction.CONFIG)
    preview = await preview_config(session, node_id, box=box, settings=settings)
    if not _SHA_RE.fullmatch(diff_sha or "") or preview.diff_sha != diff_sha:
        raise Conflict("Конфигурация изменилась после показа различий: откройте их заново.")
    if not preview.changed:
        raise Conflict("Конфигурация ноды уже совпадает с применённой: менять нечего.")
    return await _enqueue(
        session,
        node,
        NodeAction.CONFIG,
        {"config_sha": preview.root_sha, "mirrors_changed": preview.mirrors_changed},
        actor=actor,
        now=now,
        summary=f"Запущено обновление конфигурации ноды {node.name}",
        diff={"config_sha": preview.root_sha, "mirrors_changed": preview.mirrors_changed},
    )


async def enqueue_firewall(session: AsyncSession, node_id: int, *, actor: str, now: int) -> int:
    """Queue a ``node.firewall`` (re-apply the nft rules from the live mirror entry points)."""
    node = await _prepare(session, node_id, NodeAction.FIREWALL)
    return await _enqueue(
        session,
        node,
        NodeAction.FIREWALL,
        {},
        actor=actor,
        now=now,
        summary=f"Запущено применение файрвола на ноде {node.name}",
    )


async def enqueue_pause(session: AsyncSession, node_id: int, *, actor: str, now: int) -> int:
    """Queue a ``node.pause`` (stop and disable telemt on the node)."""
    node = await _prepare(session, node_id, NodeAction.PAUSE)
    return await _enqueue(
        session,
        node,
        NodeAction.PAUSE,
        {},
        actor=actor,
        now=now,
        summary=f"Запущена пауза ноды {node.name}",
    )


async def enqueue_resume(session: AsyncSession, node_id: int, *, actor: str, now: int) -> int:
    """Queue a ``node.resume`` (fresh access snapshot while stopped, then start)."""
    node = await _prepare(session, node_id, NodeAction.RESUME)
    return await _enqueue(
        session,
        node,
        NodeAction.RESUME,
        {},
        actor=actor,
        now=now,
        summary=f"Запущено возобновление ноды {node.name}",
    )


async def enqueue_remove(
    session: AsyncSession, node_id: int, *, typed_name: str, actor: str, now: int
) -> int:
    """Queue a ``node.remove``; ``typed_name`` must equal the node's name exactly."""
    node = await _prepare(session, node_id, NodeAction.REMOVE, need_ssh=False)
    if typed_name != node.name:
        raise ValidationError(
            "Имя сервера введено неверно: удаление не подтверждено.", "confirm_name"
        )
    return await _enqueue(
        session,
        node,
        NodeAction.REMOVE,
        {},
        actor=actor,
        now=now,
        summary=f"Запущено удаление ноды {node.name}",
    )


async def begin_rotation(
    session: AsyncSession, node_id: int, *, box: SecretBox, actor: str, now: int
) -> tuple[int, bool]:
    """Start (or repeat) an API key rotation; returns ``(job id, new key generated)``.

    A fresh key is generated and stored as the current one (the old key becomes the previous
    one) only when no rotation is pending. While ``api_auth_prev_enc`` is set the node may still
    run the OLD key, and rotating again would drop it: the job is queued again with the key that
    is already stored.
    """
    node = await _prepare(session, node_id, NodeAction.ROTATE_AUTH)
    if node.api_auth_enc is None:
        raise Conflict("У ноды не задан ключ API: сначала сохраните его.")
    generated = False
    if node.api_auth_prev_enc is None:
        await nodes_domain.set_api_auth(
            session, node_id, secrets.token_urlsafe(32), box=box, actor=actor, clock=_At(now)
        )
        generated = True
    job_id = await _enqueue(
        session,
        node,
        NodeAction.ROTATE_AUTH,
        {},
        actor=actor,
        now=now,
        summary=f"Запущена ротация ключа API ноды {node.name}",
        diff={"new_key": generated},
    )
    return job_id, generated


async def enqueue_release_fetch(
    session: AsyncSession, version: str, *, actor: str, now: int, allow_unlocked: bool = False
) -> int:
    """Queue a ``release.fetch`` for ``version`` (no node involved)."""
    if parse_version(version) is None:
        raise ValidationError("Версия telemt: три числа через точку, например 3.5.11", "version")
    job_id = await jobs_domain.enqueue(
        session,
        JobKind.RELEASE_FETCH.value,
        {"version": version, "allow_unlocked": allow_unlocked},
        node_id=None,
        dedup_key=f"release:{version}",
        created_by=actor,
        now=now,
    )
    await audit.record(
        session,
        actor=actor,
        action="release.fetch",
        entity_type="release",
        summary=f"Запрошена загрузка telemt {version}",
        diff={"job_id": job_id, "version": version, "allow_unlocked": allow_unlocked},
        now=now,
    )
    return job_id


async def confirm_unlisted_release(
    session: AsyncSession, version: str, arch: str, sha: str, *, actor: str, now: int
) -> int:
    """The admin confirmed the archive hash of a version that is not in the lock file.

    Stores the confirmed sha (the fetch compares it with the one it computes) and queues the fetch
    again with ``allow_unlocked``. Audit: ``release.confirm_unlisted`` with the version and sha.
    """
    if parse_version(version) is None or arch not in _ARCHES or not _SHA_RE.fullmatch(sha or ""):
        raise ValidationError("Некорректные данные подтверждения версии.")
    await put_json_setting(
        session, f"{CONFIRM_KEY_PREFIX}{version}.{arch}", sha, now=now, actor=actor
    )
    await audit.record(
        session,
        actor=actor,
        action="release.confirm_unlisted",
        entity_type="release",
        summary=f"Подтверждён хеш telemt {version} ({arch}), которого нет в lock-файле",
        diff={"version": version, "arch": arch, "tar_sha256": sha},
        now=now,
    )
    return await enqueue_release_fetch(session, version, actor=actor, now=now, allow_unlocked=True)


def confirm_setting_key(version: str, arch: str) -> str:
    """The ``settings`` key that holds the confirmed archive hash of an unlisted release."""
    return f"{CONFIRM_KEY_PREFIX}{version}.{arch}"


async def active_jobs(session: AsyncSession, node_id: int) -> list[Job]:
    """Queued or running jobs of a node (for the card and for "is something in flight")."""
    rows = await session.execute(
        select(Job).where(Job.node_id == node_id, Job.status.in_(("queued", "running")))
    )
    return list(rows.scalars())
