"""ORM behaviour: server defaults, flags, enums, column-type conventions."""

from __future__ import annotations

import re
from enum import StrEnum

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import mtpanel.db.models as models
from mtpanel.db import enums
from mtpanel.db.base import Base
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.types import IntBool

SessionMaker = async_sessionmaker[AsyncSession]


# --- column conventions (design section 4 header) -----------------------------------------


def _columns() -> list[tuple[str, sa.Column[object]]]:
    return [(t.name, c) for t in Base.metadata.tables.values() for c in t.columns]


TIMESTAMP_COLUMNS = {
    "at",
    "ts",
    "start_ts",
    "end_ts",
    "first_seen",
    "last_seen",
    "not_before",
    "run_after",
    "locked_until",
    "muted_until",
    "maintenance_until",
    "below_since",
    "not_in_runtime_since",
    "process_started_at",
    "traffic_proc_started_at",
}


def test_timestamps_are_integer_epoch_seconds() -> None:
    checked = 0
    for table, column in _columns():
        if column.name.endswith("_at") or column.name in TIMESTAMP_COLUMNS:
            assert isinstance(column.type, sa.Integer), f"{table}.{column.name}"
            checked += 1
    assert checked > 80


def test_day_columns_are_text_and_money_is_minor_integer() -> None:
    days = [(t, c) for t, c in _columns() if c.name in {"day", "paid_on", "base_date"}]
    assert {f"{t}.{c.name}" for t, c in days} >= {
        "user_node_daily.day",
        "user_daily.day",
        "node_daily.day",
        "payments.paid_on",
        "subscription_periods.base_date",
    }
    for table, column in days:
        assert isinstance(column.type, sa.Text), f"{table}.{column.name}"
    minor = [(t, c) for t, c in _columns() if c.name.endswith("_minor")]
    assert {f"{t}.{c.name}" for t, c in minor} == {"plans.price_minor", "payments.amount_minor"}
    for table, column in minor:
        assert isinstance(column.type, sa.Integer), f"{table}.{column.name}"


def test_encrypted_fields_are_blobs() -> None:
    encrypted = [(t, c) for t, c in _columns() if c.name.endswith("_enc")]
    assert {f"{t}.{c.name}" for t, c in encrypted} == {
        "settings.value_enc",
        "ssh_keys.private_key_enc",
        "nodes.api_auth_enc",
        "nodes.api_auth_prev_enc",
    }
    for table, column in encrypted:
        assert isinstance(column.type, sa.LargeBinary), f"{table}.{column.name}"


def test_only_one_float_column_exists() -> None:
    floats = [f"{t}.{c.name}" for t, c in _columns() if isinstance(c.type, sa.REAL)]
    assert floats == ["nodes.clock_skew_s"]


def test_every_model_maps_one_distinct_table() -> None:
    tables = []
    for name in models.__all__:
        if name == "Base":
            continue
        cls = getattr(models, name)
        assert issubclass(cls, Base)
        tables.append(cls.__tablename__)
    assert len(tables) == len(set(tables)) == len(Base.metadata.tables)


# --- server defaults and flags through the ORM --------------------------------------------


async def test_server_defaults_are_loaded_by_flush_without_a_lazy_load(
    sessionmaker: SessionMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        plan = models.Plan(code="p", name="P", kind="paid", created_at=1, updated_at=1)
        s.add(plan)
        await s.flush()
        user = models.User(
            username="alice",
            display_name="Alice",
            status="active",
            secret="00112233445566778899aabbccddeeff",
            plan_id=plan.id,
            created_at=1,
            updated_at=1,
        )
        node = models.Node(
            name="n1",
            status="new",
            public_ipv4="203.0.113.1",
            awg_ip="10.66.0.11",
            tls_domain="example.com",
            created_at=1,
            updated_at=1,
        )
        s.add_all([user, node])
        await s.flush()
        # Nothing here may trigger IO: attribute access on a flushed instance, no refresh.
        assert (plan.price_minor, plan.currency, plan.is_active, plan.bot_visible) == (
            0,
            "RUB",
            True,
            False,
        )
        assert plan.sort_order == 0
        assert (user.rev, user.is_system, user.notify_email, user.notify_telegram) == (
            1,
            False,
            True,
            True,
        )
        assert user.expiry_nonstandard is False
        assert (node.mode, node.layout, node.api_port, node.ssh_port, node.ssh_user) == (
            "observe",
            "managed",
            9091,
            22,
            "mtpanel",
        )
        assert (node.listen_port, node.mirror_listen_port, node.max_connections) == (
            443,
            8443,
            50000,
        )
        assert (node.use_middle_proxy, node.sync_paused, node.fast_fail_streak) == (True, False, 0)


async def test_defaults_of_composite_key_and_other_tables(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        plan = models.Plan(code="p", name="P", kind="free", created_at=1, updated_at=1)
        s.add(plan)
        await s.flush()
        user = models.User(
            username="bob",
            display_name="Bob",
            status="active",
            secret="ffeeddccbbaa99887766554433221100",
            created_at=1,
            updated_at=1,
        )
        node = models.Node(
            name="n1",
            status="active",
            public_ipv4="203.0.113.1",
            awg_ip="10.66.0.11",
            tls_domain="example.com",
            created_at=1,
            updated_at=1,
        )
        s.add_all([user, node])
        await s.flush()
        state = models.NodeUserState(node_id=node.id, user_id=user.id)
        entry = models.EntryPoint(
            node_id=node.id,
            kind="direct",
            label="main",
            host="h",
            tls_domain="example.com",
            created_at=1,
            updated_at=1,
        )
        presence = models.IpPresence(
            user_id=user.id,
            node_id=node.id,
            ip="1.2.3.4",
            ip_key="1.2.3.4",
            first_seen=1,
            last_seen=1,
        )
        run = models.DeviceRun(user_id=user.id, start_ts=1, end_ts=2, count=3)
        alert = models.Alert(
            rule="r",
            subject_key="s",
            severity="info",
            state="pending",
            title="t",
            first_at=1,
            last_at=1,
        )
        rule = models.ReminderRule(offset_days=-3, audience="user", template_key="expiry")
        note = models.Notification(
            channel="tg_admin",
            recipient="1",
            template_key="t",
            context_json="{}",
            body="b",
            dedup_key="d",
            status="pending",
            not_before=1,
            created_at=1,
        )
        job = models.Job(
            kind="node.check",
            payload_json="{}",
            status="queued",
            run_after=1,
            created_at=1,
            created_by="worker",
        )
        daily = models.UserDaily(user_id=user.id, day="2026-10-05")
        s.add_all([state, entry, presence, run, alert, rule, note, job, daily])
        await s.flush()
        assert (state.applied_rev, state.attempts, state.obs_present) == (0, 0, None)
        assert (entry.port, entry.sort_order, entry.in_links, entry.probe_enabled) == (
            443,
            0,
            True,
            True,
        )
        assert presence.ticks == 1
        assert run.partial is False
        assert (alert.ok_streak, alert.transitions, alert.notify_count) == (0, 0, 0)
        assert (rule.send_at_local, rule.plan_kinds, rule.enabled) == (
            "12:00",
            "paid,trial,free",
            True,
        )
        assert (note.include_links, note.priority, note.attempts) == (False, 5, 0)
        assert (job.attempts, job.max_attempts) == (0, 3)
        assert (daily.bytes, daily.max_sustained, daily.minutes_over) == (0, 0, 0)


async def test_flags_accept_bool_and_int_and_filter_both_ways(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        s.add_all(
            [
                models.Plan(
                    code="a", name="A", kind="paid", is_active=True, created_at=1, updated_at=1
                ),
                models.Plan(
                    code="b", name="B", kind="paid", is_active=False, created_at=1, updated_at=1
                ),
                models.Plan(
                    code="c", name="C", kind="paid", is_active=1, created_at=1, updated_at=1
                ),
                models.Plan(
                    code="d", name="D", kind="paid", is_active=0, created_at=1, updated_at=1
                ),
            ]
        )
    async with read_session(sessionmaker) as s:
        active = set(
            await s.scalars(select(models.Plan.code).where(models.Plan.is_active.is_(True)))
        )
        inactive = set(await s.scalars(select(models.Plan.code).where(models.Plan.is_active == 0)))
        assert active == {"a", "c"}
        assert inactive == {"b", "d"}
        raw = (
            await s.execute(sa.text("SELECT code, typeof(is_active), is_active FROM plans"))
        ).all()
        assert {tuple(r) for r in raw} == {
            ("a", "integer", 1),
            ("b", "integer", 0),
            ("c", "integer", 1),
            ("d", "integer", 0),
        }
        for plan in await s.scalars(select(models.Plan)):
            assert isinstance(plan.is_active, bool)


async def test_tri_state_flag_keeps_unknown_distinct_from_false(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        user = models.User(
            username="u",
            display_name="U",
            status="active",
            secret="0" * 32,
            created_at=1,
            updated_at=1,
        )
        node = models.Node(
            name="n",
            status="active",
            public_ipv4="203.0.113.1",
            awg_ip="10.66.0.11",
            tls_domain="d",
            created_at=1,
            updated_at=1,
        )
        s.add_all([user, node])
        await s.flush()
        s.add(models.NodeUserState(node_id=node.id, user_id=user.id, obs_present=False))
    async with read_session(sessionmaker) as s:
        state = (await s.execute(select(models.NodeUserState))).scalar_one()
        assert state.obs_present is False
        assert state.obs_enabled is None
        assert state.obs_in_runtime is None
        unknown = select(models.NodeUserState).where(models.NodeUserState.obs_enabled.is_(None))
        assert len((await s.scalars(unknown)).all()) == 1


async def test_blob_real_and_unicode_round_trip(sessionmaker: SessionMaker) -> None:
    blob = bytes(range(256))
    async with write_tx(sessionmaker) as s:
        s.add(
            models.SshKey(
                name="k", public_key="ssh-ed25519 AAAA", private_key_enc=blob, created_at=1
            )
        )
        s.add(
            models.Node(
                name="Нода-1",
                status="new",
                public_ipv4="203.0.113.1",
                awg_ip="10.66.0.11",
                tls_domain="d",
                clock_skew_s=-0.25,
                created_at=1,
                updated_at=1,
            )
        )
    async with read_session(sessionmaker) as s:
        assert (await s.execute(select(models.SshKey.private_key_enc))).scalar_one() == blob
        node = (await s.execute(select(models.Node))).scalar_one()
        assert node.name == "Нода-1"
        assert node.clock_skew_s == -0.25


async def test_str_enum_members_bind_and_compare_equal_to_plain_strings(
    sessionmaker: SessionMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(
            models.User(
                username="u",
                display_name="U",
                status=enums.UserStatus.DISABLED,
                disabled_reason=enums.DisabledReason.ABUSE,
                secret="0" * 32,
                created_at=1,
                updated_at=1,
            )
        )
    async with read_session(sessionmaker) as s:
        user = (
            await s.execute(
                select(models.User).where(models.User.status == enums.UserStatus.DISABLED)
            )
        ).scalar_one()
        assert user.status == "disabled"
        assert type(user.status) is str
        assert user.disabled_reason == enums.DisabledReason.ABUSE


# --- enums stay in sync with the CHECK constraints ----------------------------------------

ENUM_FOR_CHECK: dict[tuple[str, str], type[StrEnum]] = {
    ("plans", "kind"): enums.PlanKind,
    ("plans", "period_unit"): enums.PeriodUnit,
    ("users", "status"): enums.UserStatus,
    ("users", "disabled_reason"): enums.DisabledReason,
    ("subscription_periods", "source"): enums.PeriodSource,
    ("payments", "method"): enums.PaymentMethod,
    ("payments", "source"): enums.PaymentSource,
    ("payments", "status"): enums.PaymentStatus,
    ("nodes", "status"): enums.NodeStatus,
    ("nodes", "mode"): enums.NodeMode,
    ("nodes", "layout"): enums.NodeLayout,
    ("entry_points", "kind"): enums.EntryKind,
    ("rollouts", "state"): enums.RolloutState,
    ("jobs", "status"): enums.JobStatus,
    ("alerts", "severity"): enums.AlertSeverity,
    ("alerts", "state"): enums.AlertState,
    ("notification_templates", "channel"): enums.TemplateChannel,
    ("reminder_rules", "audience"): enums.ReminderAudience,
    ("notifications", "channel"): enums.NotificationChannel,
    ("notifications", "status"): enums.NotificationStatus,
    ("backups", "kind"): enums.BackupKind,
    ("backups", "status"): enums.BackupStatus,
    ("trials", "source"): enums.TrialSource,
    ("trial_codes", "source"): enums.TrialSource,
}


def _model_check_domains() -> dict[tuple[str, str], tuple[str, ...]]:
    found: dict[tuple[str, str], tuple[str, ...]] = {}
    for table in Base.metadata.tables.values():
        for constraint in table.constraints:
            if isinstance(constraint, sa.CheckConstraint):
                match = re.fullmatch(r"(\w+) IN \((.*)\)", str(constraint.sqltext))
                assert match is not None
                found[(table.name, match.group(1))] = tuple(
                    re.findall(r"'([^']*)'", match.group(2))
                )
    return found


def test_every_check_constraint_has_an_enum_with_the_same_values() -> None:
    domains = _model_check_domains()
    assert domains.keys() == ENUM_FOR_CHECK.keys()
    for key, enum_cls in ENUM_FOR_CHECK.items():
        assert domains[key] == enums.values(enum_cls), key


def test_enum_values_are_lowercase_identifiers() -> None:
    all_enums: list[type[StrEnum]] = [*ENUM_FOR_CHECK.values(), enums.JobKind, enums.ProbeOutcome]
    for enum_cls in all_enums:
        for member in enum_cls:
            assert re.fullmatch(r"[a-z][a-z0-9_.]*", member.value), member
            assert str(member) == member.value


def test_documented_but_unconstrained_vocabularies() -> None:
    assert {m.value for m in enums.JobKind} == {
        "node.check",
        "node.install",
        "node.upgrade",
        "node.config",
        "node.firewall",
        "node.pause",
        "node.resume",
        "node.remove",
        "node.rotate_auth",
        "release.fetch",
    }
    assert {m.value for m in enums.ProbeOutcome} == {
        "ok",
        "tcp_timeout",
        "tcp_refused",
        "tcp_reset",
        "tls_timeout",
        "tls_reset",
        "tls_bad_digest",
        "mtproto_timeout",
        "mtproto_bad",
        "skipped",
    }


def test_check_in_renders_sql_and_rejects_quotes() -> None:
    assert enums.check_in("kind", enums.PlanKind) == "kind IN ('paid', 'free', 'trial')"
    assert enums.sql_list(enums.JobStatus.QUEUED, enums.JobStatus.RUNNING) == "'queued', 'running'"

    class Evil(StrEnum):
        BAD = "a'b"

    with pytest.raises(ValueError, match="quote"):
        enums.check_in("x", Evil)


def test_int_bool_type_coercions() -> None:
    flag = IntBool()
    dialect = sa.create_engine("sqlite://").dialect
    assert flag.process_bind_param(True, dialect) == 1
    assert flag.process_bind_param(False, dialect) == 0
    assert flag.process_bind_param(1, dialect) == 1
    assert flag.process_bind_param(0, dialect) == 0
    assert flag.process_bind_param(None, dialect) is None
    assert flag.process_result_value(1, dialect) is True
    assert flag.process_result_value(0, dialect) is False
    assert flag.process_result_value(None, dialect) is None


@pytest.mark.parametrize(
    "bad", ["0", "1", "false", "true", "", "off", 2, -1, 1.0, 0.0, b"1", [], (), object()]
)
def test_int_bool_rejects_everything_but_booleans_and_zero_one(bad: object) -> None:
    """``bool("0")`` is True: an unparsed form field must not silently flip a flag on."""
    dialect = sa.create_engine("sqlite://").dialect
    with pytest.raises(TypeError, match="a flag must be True, False, 0, 1 or None"):
        IntBool().process_bind_param(bad, dialect)


async def test_a_string_flag_fails_the_flush_and_stores_nothing(sessionmaker: SessionMaker) -> None:
    with pytest.raises(sa.exc.StatementError, match="a flag must be True, False, 0, 1 or None"):
        async with write_tx(sessionmaker) as s:
            s.add(
                models.Plan(
                    code="p", name="P", kind="paid", is_active="0", created_at=1, updated_at=1
                )
            )
    async with read_session(sessionmaker) as s:
        assert (await s.execute(select(sa.func.count()).select_from(models.Plan))).scalar_one() == 0


async def test_a_string_flag_in_a_filter_is_rejected_too(sessionmaker: SessionMaker) -> None:
    async with read_session(sessionmaker) as s:
        with pytest.raises(sa.exc.StatementError, match="a flag must be"):
            await s.execute(select(models.Plan).where(models.Plan.is_active == "0"))  # type: ignore[arg-type]
