"""T16: migration 0007, the ``[trial]`` config, the trial unit, templates, docs and the DB seed."""

from __future__ import annotations

import importlib.util
import re
import sqlite3
import tomllib
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.channels.render import render
from mtpanel.config import Settings, Trial
from mtpanel.db import migrate
from mtpanel.db.engine import create_empty_database
from mtpanel.db.seed import ensure_trial_plan
from mtpanel.domain.user_notices import user_context
from tests.unit.test_deploy_control import SYSTEMD, TRIAL, exec_args, load_unit

ROOT = Path(__file__).resolve().parents[2]


# --- migration 0007 ---------------------------------------------------------------------------


def _database_at_0006(tmp_path: Path) -> Path:
    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0006")
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO plans(code, name, kind, created_at, updated_at) VALUES ('p','P','paid',1,1)"
    )
    conn.execute(
        "INSERT INTO users(username, display_name, status, plan_id, secret, email, created_at,"
        " updated_at) VALUES ('ivan','Ivan','active',1,'00112233445566778899aabbccddee00',"
        " 'ivan@x.org',1,1)"
    )
    conn.commit()
    conn.close()
    assert migrate.current_revision(path) == "0006"
    return path


def test_0006_is_the_parent_of_0007() -> None:
    path = migrate.MIGRATIONS_DIR / "versions" / "0007_trials.py"
    spec = importlib.util.spec_from_file_location("migration_0007", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == ("0007", "0006")
    with pytest.raises(NotImplementedError):
        module.downgrade()


def test_upgrade_0006_to_0007_adds_the_tables_and_keeps_every_row(tmp_path: Path) -> None:
    path = _database_at_0006(tmp_path)
    migrate.upgrade(path)
    assert migrate.current_revision(path) == migrate.head_revision()
    migrate.assert_schema_at_head(path)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        assert conn.execute("SELECT username, email FROM users").fetchall() == [
            ("ivan", "ivan@x.org")
        ]
        assert [r[1] for r in conn.execute("PRAGMA table_info(trials)")] == [
            "id", "email_hash", "legacy_hash", "email", "user_id", "telegram_user_id", "source",
            "created_at", "expires_at", "ended_mail_at", "converted_at", "deleted_at",
        ]  # fmt: skip
        assert [r[1] for r in conn.execute("PRAGMA table_info(trial_codes)")] == [
            "id", "email_hash", "code_hash", "source", "telegram_user_id", "created_at",
            "expires_at", "attempts", "used_at",
        ]  # fmt: skip
        # nothing is seeded by the migration
        assert conn.execute("SELECT count(*) FROM trials").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM plans").fetchone() == (1,)
        ins = (
            "INSERT INTO trials(email_hash, telegram_user_id, source, created_at, expires_at)"
            " VALUES (?, ?, ?, 1, 2)"
        )
        conn.execute(ins, ("h1", 5, "web"))
        conn.execute(ins, (None, None, "legacy"))  # NULL hashes / ids never collide
        conn.execute(ins, (None, None, "legacy"))
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute(ins, ("h1", 6, "web"))  # one trial per address
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute(ins, ("h2", 5, "bot"))  # one trial per Telegram id
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute(ins, ("h3", 7, "mail"))
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            conn.execute("UPDATE trials SET user_id = 99 WHERE email_hash = 'h1'")
    finally:
        conn.close()


def test_the_design_docs_carry_the_0007_sql() -> None:
    for name in ("docs/design/architecture.md", "docs/design/architecture.ru.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for needle in (
            "CREATE TABLE trials (",
            "CREATE TABLE trial_codes (",
            "ix_trial_codes_tg",
            "legacy_hash TEXT",
        ):
            assert needle in text, (name, needle)


# --- the [trial] section ----------------------------------------------------------------------


def test_trial_defaults_are_the_decided_ones() -> None:
    cfg = Settings(env="dev").trial
    assert cfg.enabled is False
    assert (cfg.listen, cfg.listen_host, cfg.listen_port) == ("10.99.0.1:7712", "10.99.0.1", 7712)
    assert [str(n) for n in cfg.allowed_sources] == ["10.99.0.222/32"]
    assert (cfg.length_hours, cfg.code_ttl_s, cfg.code_attempts, cfg.resend_cooldown_s) == (
        24, 900, 5, 60,
    )  # fmt: skip
    assert (cfg.codes_per_email_hour, cfg.codes_global_hour, cfg.trials_per_day) == (3, 30, 50)
    assert (cfg.delete_after_days, cfg.plan_code) == (7, "trial")
    assert cfg.disposable_domains_file == Path("/etc/mtpanel/disposable_domains.txt")


@pytest.mark.parametrize(
    "bad",
    [
        {"listen": "10.99.0.1"},
        {"listen": ":7712"},
        {"listen": "10.99.0.1:0"},
        {"listen": "10.99.0.1:70000"},
        {"listen": "10.99.0.1:http"},
        {"allowed_sources": ["0.0.0.0/0"]},
        {"allowed_sources": ["not-a-network"]},
        {"length_hours": 0},
        {"code_attempts": 0},
        {"trials_per_day": 0},
        {"plan_code": "has space"},
        {"unknown_key": 1},
    ],
)
def test_trial_rejects_nonsense(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Trial(**bad)


def test_trial_accepts_a_cidr_list_and_a_bare_ip() -> None:
    cfg = Trial(allowed_sources=["10.99.0.0/24", "10.99.3.5"], listen="127.0.0.1:7712")
    assert [str(n) for n in cfg.allowed_sources] == ["10.99.0.0/24", "10.99.3.5/32"]


@pytest.mark.parametrize(
    "path", ["deploy/control/mtpanel.toml.example", "deploy/control/colocated/mtpanel.toml.example"]
)
def test_the_example_configs_document_every_trial_field(path: str) -> None:
    text = (ROOT / path).read_text(encoding="utf-8")
    data = tomllib.loads(
        text.replace("<PANEL_HOST>", "p.example").replace("<EGRESS_IP>", "203.0.113.1")
    )
    assert set(data["trial"]) == set(Trial.model_fields)
    assert data["trial"]["enabled"] is False  # off until the cutover night
    section = text[text.index("[trial]") :]
    for field in Trial.model_fields:
        assert re.search(rf"^{field} = ", section, re.MULTILINE), field


# --- the unit ---------------------------------------------------------------------------------


def test_the_unit_stays_stopped_after_the_clean_exit_of_a_disabled_trial_api() -> None:
    """`trial serve` exits 0 while `[trial] enabled = false`. systemd restarts a clean exit only
    for Restart=always (and Restart=on-success); on-failure leaves the unit stopped, so a unit
    that somebody enabled neither loops nor takes the port of the old service."""
    unit = load_unit(TRIAL)
    assert unit.single("Service", "Restart") == "on-failure"
    text = (SYSTEMD / TRIAL).read_text()
    assert not re.search(r"^Restart=(always|on-success)$", text, re.MULTILINE)
    assert not re.search(r"^SuccessExitStatus=", text, re.MULTILINE)


def test_the_trial_unit_is_hardened_like_the_web_unit_and_capped() -> None:
    unit = load_unit(TRIAL)
    web = load_unit("mtpanel-web.service")
    assert exec_args(unit) == [
        "/opt/mtpanel/current/.venv/bin/python", "-m", "mtpanel.cli", "trial", "serve",
    ]  # fmt: skip
    assert unit.single("Service", "User") == "mtpanel"
    assert unit.single("Service", "MemoryMax") == "120M"
    assert unit.single("Service", "CPUQuota") == "15%"
    assert unit.single("Service", "OOMScoreAdjust") == "500"
    assert unit.values("Service", "LoadCredential") == ["master.key:/etc/mtpanel/master.key"]
    # the same hardening list as the web unit (everything but the paths and the sockets)
    for key in (
        "NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateDevices",
        "ProtectProc", "ProcSubset", "UMask", "CapabilityBoundingSet", "RestrictAddressFamilies",
        "SystemCallFilter", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
        "ProtectControlGroups", "ProtectClock", "RestrictNamespaces", "RestrictRealtime",
        "RestrictSUIDSGID", "LockPersonality", "SystemCallArchitectures",
    ):  # fmt: skip
        assert unit.values("Service", key) == web.values("Service", key), key
    # a TCP listener, but no admin socket and no static files
    text = (SYSTEMD / TRIAL).read_text()
    assert "web.sock" not in text
    assert "uvicorn" not in text  # the CLI starts it with the right flags
    assert unit.values("Service", "ReadWritePaths") == ["/var/lib/mtpanel"]
    # `trial serve` exits 0 while [trial] enabled = false: a clean exit must stay stopped
    assert unit.single("Service", "Restart") == "on-failure"
    assert unit.single("Service", "RestartSec") == "5"


# --- templates --------------------------------------------------------------------------------


def test_the_trial_templates_render_in_russian() -> None:
    subject, body = render(
        "user.trial_code", "email", {"code": "******", "ttl_minutes": 15, "admin_contact": "@adm"}
    )
    assert subject == "Код для пробного доступа"
    assert "******" in body
    assert "15 минут" in body
    assert "@adm" in body
    context = user_context(
        username="tr_a_1234",
        display_name="Ivan",
        expires_at=1_790_086_400,
        now=1_790_090_000,
        admin_contact="@adm",
        bot_link="https://t.me/the_bot",
    )
    subject, body = render("user.trial_ended", "email", context)
    assert subject == "Пробный доступ к прокси закончился"
    assert "Ivan" in body
    assert "@adm" in body  # how to pay
    assert "https://t.me/the_bot" in body  # the bot paragraph (T13)
    assert "tg://" not in body  # links go only in the welcome message
    assert "не был оплачен" in body  # the deletion notice


# --- the plan seed ----------------------------------------------------------------------------


async def test_the_trial_plan_is_created_once_and_never_overwritten(session: AsyncSession) -> None:
    plan = await ensure_trial_plan(session, "trial", now=100)
    assert (plan.kind, plan.period_unit, plan.period_count, plan.price_minor) == (
        "trial", "day", 1, 0,
    )  # fmt: skip
    assert (plan.is_active, plan.bot_visible, plan.devices) == (True, False, None)
    plan.name = "Мой пробный"
    await session.flush()
    again = await ensure_trial_plan(session, "trial", now=200)
    assert again.id == plan.id
    assert again.name == "Мой пробный"  # an admin's edit survives
    other = await ensure_trial_plan(session, "trial-2", now=300)
    assert other.id != plan.id
