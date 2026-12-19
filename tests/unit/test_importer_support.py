"""Helpers shared by the ``test_importer_*`` modules, plus tests of the helpers themselves.

The legacy fixtures live in ``tests/fixtures/legacy`` and are synthetic: every secret is an
obviously fake placeholder. The files that share a name with real legacy data
(``users_meta.json``, ``notification_log.jsonl``, ``config.toml``) carry a ``.fixture`` infix:
``.gitignore`` hides those exact names so that real data can never be committed, and it would hide
the fixtures with them. ``FIXTURE_SECRETS`` collects every secret-like value of them (user
secrets, the ad tag, the config passwords) so tests can scan any output for a leak.
"""

from __future__ import annotations

import tomllib
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from sqlalchemy import text as sql_text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.importer import (
    DbState,
    ImportOptions,
    ImportPlan,
    LegacyState,
    load_legacy,
    plan_import,
)
from mtpanel.importer.plan import DbEntryPoint, DbNode, DbUser, UserItem
from mtpanel.timeutil import FAKE_CLOCK_START, FakeClock

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "legacy"
CLEAN = FIXTURES / "clean"

#: The "now" of every importer test: 2026-01-01T00:00:00Z.
NOW = int(FAKE_CLOCK_START.timestamp())

SECRET_A = "00112233445566778899aabbccddeeff"  # alice in the fixtures
SECRET_B = "0123456789abcdef0123456789abcdef"  # bob


def settings() -> Settings:
    return Settings(env="dev")


def options(**changes: Any) -> ImportOptions:
    """Options with a frozen clock (override any field with keyword arguments)."""
    return replace(ImportOptions(clock=FakeClock(NOW)), **changes)


def _fixture_secrets() -> frozenset[str]:
    with (FIXTURES / "telemt.toml").open("rb") as fh:
        telemt = tomllib.load(fh)
    with (FIXTURES / "config.fixture.toml").open("rb") as fh:
        config = tomllib.load(fh)
    access = telemt["access"]
    values = set(access["users"].values()) | set(access["user_ad_tags"].values())
    values |= {
        config["admin"]["password_hash"],
        config["app"]["secret_key"],
        config["smtp"]["app_password"],
    }
    return frozenset(values)


FIXTURE_SECRETS = _fixture_secrets()


def assert_no_secrets(*texts: str) -> None:
    """Fail when any fixture secret (any case, or its first 16 characters) appears in ``texts``."""
    for text in texts:
        low = text.lower()
        for secret in FIXTURE_SECRETS:
            assert secret.lower() not in low, "a fixture secret leaked"
            assert secret.lower()[:16] not in low, "the start of a fixture secret leaked"
        assert "tg://" not in low
        assert "secret=ee" not in low


def load_main() -> LegacyState:
    """The messy fixture set (valid and invalid users, all four files)."""
    return load_legacy(
        FIXTURES / "telemt.toml",
        FIXTURES / "users_meta.fixture.json",
        FIXTURES / "notification_log.fixture.jsonl",
        FIXTURES / "config.fixture.toml",
    )


def load_clean() -> LegacyState:
    """Valid users only, with the main ``config.toml``."""
    return load_legacy(
        CLEAN / "telemt.toml",
        CLEAN / "users_meta.fixture.json",
        None,
        FIXTURES / "config.fixture.toml",
    )


def load_text(
    tmp_path: Path,
    telemt: str,
    meta: str | None = None,
    config: str | None = None,
    log: str | None = None,
) -> LegacyState:
    """Write the given file contents under ``tmp_path`` and load them."""
    paths: dict[str, Path | None] = {"meta": None, "config": None, "log": None}
    (tmp_path / "telemt.toml").write_text(telemt, encoding="utf-8")
    for key, name, body in (
        ("meta", "users_meta.json", meta),
        ("config", "config.toml", config),
        ("log", "notification_log.jsonl", log),
    ):
        if body is not None:
            paths[key] = tmp_path / name
            (tmp_path / name).write_text(body, encoding="utf-8")
    return load_legacy(tmp_path / "telemt.toml", paths["meta"], paths["log"], paths["config"])


def plan_of(
    legacy: LegacyState,
    db: DbState | None = None,
    **changes: Any,
) -> ImportPlan:
    return plan_import(legacy, db if db is not None else DbState(), settings(), options(**changes))


def item_of(plan: ImportPlan, username: str) -> UserItem:
    return next(i for i in plan.users if i.username == username)


def db_user(username: str = "alice", **fields: Any) -> DbUser:
    base: dict[str, Any] = {
        "id": 1,
        "username": username,
        "is_system": False,
        "status": "active",
        "disabled_reason": None,
        "secret": SECRET_A,
        "expires_at": None,
        "imported": True,
    }
    base.update(fields)
    return DbUser(**base)


def db_state(
    users: list[DbUser] | None = None,
    nodes: list[DbNode] | None = None,
    entry_points: list[DbEntryPoint] | None = None,
) -> DbState:
    return DbState(
        users={u.username: u for u in users or []},
        nodes={n.name: n for n in nodes or []},
        entry_points=tuple(entry_points or []),
    )


def entry(
    id: int,
    host: str,
    port: int = 443,
    tls_domain: str = "a.example.com",
    **fields: Any,
) -> DbEntryPoint:
    base: dict[str, Any] = {
        "id": id,
        "node_id": 1,
        "node_status": "active",
        "kind": "direct",
        "label": f"entry {id}",
        "host": host,
        "port": port,
        "tls_domain": tls_domain,
        "sort_order": id * 10,
        "in_links": True,
    }
    base.update(fields)
    return DbEntryPoint(**base)


def legacy_entries(legacy: LegacyState) -> list[DbEntryPoint]:
    """Entry points that exactly mirror the legacy ``[[links]]`` (registered by hand)."""
    assert legacy.config is not None
    return [
        entry(link.index + 1, link.server, link.port, link.domain) for link in legacy.config.links
    ]


def telemt_text(users: dict[str, str], expirations: dict[str, str] | None = None) -> str:
    """A minimal telemt.toml for the given ``username -> secret`` map."""
    lines = ["[access.users]"]
    lines += [f'"{name}" = "{secret}"' for name, secret in users.items()]
    if expirations:
        lines.append("[access.user_expirations]")
        lines += [f'"{name}" = "{value}"' for name, value in expirations.items()]
    return "\n".join(lines) + "\n"


def generated_users(count: int) -> tuple[str, str]:
    """``(telemt.toml, users_meta.json)`` text for ``count`` generated valid users."""
    import json

    users: dict[str, str] = {}
    expirations: dict[str, str] = {}
    meta: dict[str, Any] = {}
    for n in range(count):
        name = f"user{n:05d}"
        users[name] = f"{n:032x}"
        if n % 10:  # one in ten has no expiry
            day = 1 + n % 28
            expirations[name] = f"2026-{1 + n % 12:02d}-{day:02d}T20:59:00Z"
        meta[name] = {"email": f"{name}@example.com", "notify": bool(n % 2)}
    return telemt_text(users, expirations), json.dumps({"templates": {}, "users": meta})


def failing_on_call(
    original: Callable[..., Awaitable[Any]], at: int, exc: Exception
) -> Callable[..., Awaitable[Any]]:
    """Wrap an async function so that its ``at``-th call (1-based) raises ``exc``."""
    calls = 0

    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == at:
            raise exc
        return await original(*args, **kwargs)

    return wrapper


#: Tables an import may touch; ``dump_tables`` compares them before and after a run.
IMPORT_TABLES = (
    "users",
    "plans",
    "subscription_periods",
    "audit_log",
    "nodes",
    "entry_points",
    "node_user_state",
)

#: A link set on global addresses, so that a node can be registered from it (design 11.7).
EDGE_CONFIG = (
    '[[links]]\nlabel = "edge - direct"\nserver = "8.8.8.8"\ndomain = "a.example.com"\n'
    '[[links]]\nlabel = "edge - alt"\nserver = "8.8.4.4"\ndomain = "b.example.com"\n'
    "port = 8443\n"
)
EDGE_NODE = {
    "node_name": "edge",
    "node_ips": ("8.8.8.8", "8.8.4.4"),
    "node_awg_ip": "10.66.0.10",
}


async def dump_tables(sm: async_sessionmaker[AsyncSession]) -> dict[str, list[tuple[Any, ...]]]:
    """Every row of the import tables, ordered by rowid (to compare two database states)."""
    out: dict[str, list[tuple[Any, ...]]] = {}
    async with sm() as session:
        for table in IMPORT_TABLES:
            rows = await session.execute(sql_text(f"SELECT * FROM {table} ORDER BY 1, 2"))
            out[table] = [tuple(row) for row in rows]
    return out


async def table_count(sm: async_sessionmaker[AsyncSession], table: str) -> int:
    async with sm() as session:
        result = await session.execute(sql_text(f"SELECT count(*) FROM {table}"))
        return int(result.scalar_one())


# --- tests of the helpers ----------------------------------------------------------------


def test_fixture_secrets_cover_users_tags_and_config_passwords() -> None:
    assert "00112233445566778899aabbccddeeff" in FIXTURE_SECRETS
    assert "cafebabecafebabecafebabecafebabe" in FIXTURE_SECRETS  # the ad tag
    assert "fixture-smtp-password" in FIXTURE_SECRETS
    assert len(FIXTURE_SECRETS) >= 16


def test_assert_no_secrets_detects_a_leak() -> None:
    assert_no_secrets("nothing to see here")
    for leaked in (SECRET_A, SECRET_A.upper(), f"x {SECRET_A[:16]} y", "tg://proxy?x"):
        try:
            assert_no_secrets(leaked)
        except AssertionError:
            continue
        raise AssertionError(f"{leaked!r} was not detected")


def test_generated_users_are_valid_and_distinct() -> None:
    telemt, meta = generated_users(25)
    users = tomllib.loads(telemt)["access"]["users"]
    assert len(users) == 25
    assert len(set(users.values())) == 25
    assert all(len(secret) == 32 for secret in users.values())
    assert len(tomllib.loads(telemt)["access"]["user_expirations"]) == 22  # n = 0, 10, 20 have none
    assert meta.startswith("{")
