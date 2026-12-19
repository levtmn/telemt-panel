"""Edge cases of ``mtpanel.domain.alerts_rules`` found by mutation checks.

The tables of ``test_alerts_rules.py`` cover the thresholds; these tests pin the remaining
corners: the immutability of the input/output records, the exact minimum each threshold accepts,
the defaults of the fact records, the titles of *clear* findings and a few unknown-data cases.
"""

from __future__ import annotations

import dataclasses
from dataclasses import FrozenInstanceError
from typing import Any

import pytest

from mtpanel.domain import alerts_rules as ar
from mtpanel.domain.alerts_rules import (
    DEFAULT_THRESHOLDS,
    DeviceEpisode,
    EntryFacts,
    HostFacts,
    NodeFacts,
    RuleInput,
    Thresholds,
    run_rules,
)
from mtpanel.i18n.ru import format_bytes_ru
from tests.unit.test_alerts_rules import judge_one, verdict
from tests.unit.test_alerts_support import (
    T0,
    entry,
    episode,
    expired_fact,
    make_finding,
    node,
    rule_input,
)

# ---------------------------------------------------------------------------
# Records are immutable and slotted
# ---------------------------------------------------------------------------


def _instances() -> list[Any]:
    return [
        make_finding(),
        Thresholds(),
        node(),
        entry(),
        episode(),
        expired_fact(),
        HostFacts(),
        ar.SyncState(),
        rule_input(),
        run_rules(rule_input()),
    ]


@pytest.mark.parametrize("instance", _instances(), ids=lambda obj: type(obj).__name__)
def test_records_are_frozen_and_slotted(instance: Any) -> None:
    first_field = dataclasses.fields(instance)[0].name
    with pytest.raises(FrozenInstanceError):
        setattr(instance, first_field, getattr(instance, first_field))
    assert not hasattr(instance, "__dict__")


def test_every_dataclass_of_the_module_is_covered_above() -> None:
    declared = {
        obj
        for obj in vars(ar).values()
        if isinstance(obj, type) and dataclasses.is_dataclass(obj) and obj.__module__ == ar.__name__
    }
    assert declared == {type(obj) for obj in _instances()}


# ---------------------------------------------------------------------------
# Thresholds: the smallest accepted value and the one below it
# ---------------------------------------------------------------------------

#: field -> (smallest accepted value, extra keywords that keep the whole set consistent)
_MINIMUM: dict[str, tuple[float, dict[str, float]]] = {
    "api_down_polls": (1, {}),
    "unreachable_polls": (1, {}),
    "not_ready_after_s": (0, {}),
    "not_ready_clear_s": (0, {}),
    "full_poll_stale_after_s": (1, {}),
    "clock_skew_clear_s": (0, {}),
    "clock_skew_warn_s": (0.5, {"clock_skew_clear_s": 0.1, "clock_skew_crit_s": 0.9}),
    "clock_skew_crit_s": (0.9, {"clock_skew_clear_s": 0.1, "clock_skew_warn_s": 0.5}),
    "conn_capacity_pct": (1, {"conn_capacity_clear_pct": 0}),
    "conn_capacity_clear_pct": (0, {}),
    "version_drift_after_s": (0, {}),
    "backup_stale_after_s": (0, {}),
    "disk_low_pct": (1, {}),
    "wal_large_bytes": (1, {}),
    "proxy_protocol_clear_s": (0, {}),
    "clear_checks": (1, {}),
}


@pytest.mark.parametrize("name", sorted(_MINIMUM))
def test_each_threshold_accepts_its_smallest_value(name: str) -> None:
    value, extra = _MINIMUM[name]
    th = Thresholds(**{name: value, **extra})  # type: ignore[arg-type]
    assert getattr(th, name) == value


def test_the_minimum_table_names_every_threshold() -> None:
    assert set(_MINIMUM) == set(Thresholds.__dataclass_fields__)


@pytest.mark.parametrize(
    "name",
    [
        "api_down_polls",
        "unreachable_polls",
        "full_poll_stale_after_s",
        "conn_capacity_pct",
        "disk_low_pct",
        "wal_large_bytes",
        "clear_checks",
    ],
)
def test_thresholds_with_a_minimum_of_one_reject_zero(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        Thresholds(**{name: 0})


@pytest.mark.parametrize(
    "name",
    [
        "not_ready_after_s",
        "not_ready_clear_s",
        "version_drift_after_s",
        "backup_stale_after_s",
        "proxy_protocol_clear_s",
        "conn_capacity_clear_pct",
        "clock_skew_clear_s",
    ],
)
def test_thresholds_that_may_be_zero_reject_negative_values(name: str) -> None:
    with pytest.raises(ValueError, match=name):
        Thresholds(**{name: -1})


def test_clock_skew_clear_must_be_strictly_below_warn() -> None:
    with pytest.raises(ValueError, match="clear < warn < crit"):
        Thresholds(clock_skew_clear_s=5, clock_skew_warn_s=5, clock_skew_crit_s=60)
    with pytest.raises(ValueError, match="clear < warn < crit"):
        Thresholds(clock_skew_clear_s=5, clock_skew_warn_s=60, clock_skew_crit_s=60)
    assert Thresholds(clock_skew_clear_s=5, clock_skew_warn_s=5.5, clock_skew_crit_s=6)


@pytest.mark.parametrize(
    "key",
    [
        "alerts.not_ready_after_s",
        "alerts.not_ready_clear_s",
        "alerts.version_drift_after_s",
        "alerts.backup_stale_after_s",
        "alerts.proxy_protocol_clear_s",
        "alerts.conn_capacity_clear_pct",
        "alerts.clock_skew_clear_s",
    ],
)
def test_settings_may_hold_zero_where_zero_is_allowed(key: str) -> None:
    th = Thresholds.from_values({key: 0})
    assert getattr(th, ar.SETTING_KEYS[key]) == 0


def test_settings_naming_the_key_of_a_negative_value() -> None:
    with pytest.raises(ValueError, match=r"invalid setting alerts\.not_ready_after_s"):
        Thresholds.from_values({"alerts.not_ready_after_s": -1})


# ---------------------------------------------------------------------------
# Defaults of the fact records: "nothing known" must never look like a problem
# ---------------------------------------------------------------------------


def test_node_facts_default_to_a_healthy_unknown_node() -> None:
    facts = NodeFacts(node_id=1, name="n", status="active")
    assert facts.fast_fail_streak == 0
    assert facts.maintenance_until is None
    assert facts.ssh_reachable is None
    assert facts.ready is None
    assert facts.version is None
    assert facts.clock_skew_s is None
    assert facts.connections is None
    assert facts.max_connections is None
    assert facts.censorship_domains is None
    assert facts.mirror_ips_seen == frozenset()
    finding = judge_one("node_api_down", RuleInput(now=T0, nodes=(facts,)))
    assert verdict(finding) == "clear"


def test_entry_host_episode_and_input_defaults() -> None:
    assert EntryFacts(1, 1, "direct", "l", "h", "d").mirror_source_ip is None
    assert DeviceEpisode(1, "u", T0, 2, 3).ended_at is None
    host = HostFacts()
    assert host.backup_upload_enabled is True
    assert (host.disk_total_bytes, host.disk_free_bytes, host.wal_bytes) == (None, None, None)
    assert host.last_backup_uploaded_at is None
    assert host.backup_baseline_at is None
    assert host.failed_notifications is None
    inp = RuleInput(now=T0)
    assert inp.nodes == ()
    assert inp.entry_points == ()
    assert inp.device_episodes == ()
    assert inp.host is None
    assert inp.pinned_version is None
    assert inp.rollout_active is False


def test_a_running_rollout_is_off_by_default_so_drift_is_judged() -> None:
    facts = NodeFacts(node_id=1, name="n", status="active", version="1.0")
    inp = RuleInput(now=T0, nodes=(facts,), pinned_version="2.0")
    assert verdict(judge_one("version_drift", inp)) == "met"


# ---------------------------------------------------------------------------
# Long free texts are shortened, but only past the limit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("n" * 63, "n" * 63),
        ("n" * 64, "n" * 64),  # exactly the limit stays whole
        ("n" * 65, "n" * 63 + "…"),
    ],
)
def test_node_names_are_shortened_only_past_64_characters(name: str, shown: str) -> None:
    finding = judge_one("node_api_down", rule_input(nodes=(node(1, name=name),)))
    assert finding.details["Узел"] == shown
    assert finding.title_ru.startswith(f"Узел «{shown}»")


# ---------------------------------------------------------------------------
# Corners of node_conn_capacity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("connections", "limit", "expected"),
    [(0, 1, "clear"), (1, 1, "met"), (2, 1, "met")],
)
def test_node_conn_capacity_with_a_limit_of_one(
    connections: int, limit: int, expected: str
) -> None:
    inp = rule_input(nodes=(node(1, connections=connections, max_connections=limit),))
    assert verdict(judge_one("node_conn_capacity", inp)) == expected


@pytest.mark.parametrize(("connections", "limit"), [(0, 100), (50, 100), (70, 100), (80, 100)])
def test_node_conn_capacity_title_of_a_problem_free_node_is_generic(
    connections: int, limit: int
) -> None:
    inp = rule_input(nodes=(node(1, name="fra-1", connections=connections, max_connections=limit),))
    finding = judge_one("node_conn_capacity", inp)
    assert not finding.condition_met
    assert finding.title_ru == "Узел «fra-1»: мало свободных соединений"
    assert finding.details["Занято"] is not None  # the number is still shown


# ---------------------------------------------------------------------------
# Corners of node_clock_skew
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("skew", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_clock_skew_is_unknown_and_not_displayed(skew: float) -> None:
    finding = judge_one("node_clock_skew", rule_input(nodes=(node(1, clock_skew_s=skew),)))
    assert verdict(finding) == "undecided"
    assert finding.details["Расхождение часов (узел минус панель)"] is None
    assert finding.title_ru.endswith("часы расходятся с панелью")


@pytest.mark.parametrize("skew", [0.0, 4.9, -4.9])
def test_a_clear_clock_skew_title_has_no_number(skew: float) -> None:
    finding = judge_one("node_clock_skew", rule_input(nodes=(node(1, clock_skew_s=skew),)))
    assert verdict(finding) == "clear"
    assert finding.title_ru == "Узел «fra-1»: часы расходятся с панелью"


# ---------------------------------------------------------------------------
# Corners of device_over
# ---------------------------------------------------------------------------


def test_device_over_with_two_open_episodes_that_started_together_keeps_the_first() -> None:
    first = episode(1, started_at=T0, allowed=2, max_sustained=3)
    second = episode(1, started_at=T0, allowed=2, max_sustained=9)
    finding = judge_one("device_over", rule_input(episodes=(first, second)))
    assert finding.details["Устройств не менее 10 мин"] == 3
    swapped = judge_one("device_over", rule_input(episodes=(second, first)))
    assert swapped.details["Устройств не менее 10 мин"] == 9


def test_device_over_clear_title_names_no_numbers() -> None:
    closed = episode(1, username="anna", ended_at=T0 + 60)
    finding = judge_one("device_over", rule_input(episodes=(closed,)))
    assert not finding.condition_met
    assert finding.title_ru == "Пользователь «anna»: превышен лимит устройств"


# ---------------------------------------------------------------------------
# Corners of the host rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("total", "free", "expected"),
    [
        (100, 0, "met"),  # a completely full disk is the worst case, not "unknown"
        (1, 0, "met"),
        (1, 1, "clear"),
        (100, 15, "clear"),
        (100, 14, "met"),
        (100, 100, "clear"),
        (100, 101, "undecided"),
        (100, -1, "undecided"),
        (0, 0, "undecided"),
    ],
)
def test_disk_low_extremes(total: int, free: int, expected: str) -> None:
    finding = judge_one(
        "disk_low", rule_input(host=HostFacts(disk_total_bytes=total, disk_free_bytes=free))
    )
    assert verdict(finding) == expected


def test_disk_low_shows_nothing_for_a_total_it_cannot_trust() -> None:
    finding = judge_one(
        "disk_low", rule_input(host=HostFacts(disk_total_bytes=10**9, disk_free_bytes=None))
    )
    assert verdict(finding) == "undecided"
    assert finding.details == {"Свободно": None, "Всего": None}
    finding = judge_one(
        "disk_low", rule_input(host=HostFacts(disk_total_bytes=None, disk_free_bytes=10**9))
    )
    assert finding.details == {"Свободно": None, "Всего": None}


def test_disk_low_clear_finding_keeps_the_generic_title_and_the_numbers() -> None:
    host = HostFacts(disk_total_bytes=1000, disk_free_bytes=500)
    finding = judge_one("disk_low", rule_input(host=host))
    assert finding.title_ru == "Мало места на диске панели"
    assert finding.details["Всего"] == format_bytes_ru(1000)


def test_titles_of_clear_host_findings_are_generic() -> None:
    wal = judge_one("db_wal_large", rule_input(host=HostFacts(wal_bytes=1)))
    assert wal.title_ru == "Файл WAL базы панели слишком большой"
    assert wal.details["Размер WAL"] == format_bytes_ru(1)
    stale = judge_one(
        "backup_stale", rule_input(T0, host=HostFacts(last_backup_uploaded_at=T0 - 60))
    )
    assert stale.title_ru == "Нет свежей загруженной резервной копии"
    never = judge_one("backup_stale", rule_input(T0, host=HostFacts(backup_baseline_at=T0 - 60)))
    assert never.title_ru == "Нет свежей загруженной резервной копии"
    notify = judge_one("notify_failed", rule_input(host=HostFacts(failed_notifications=0)))
    assert notify.title_ru == "Не удалось доставить уведомления"
    assert notify.details == {"Не доставлено": 0}


def test_default_thresholds_object_is_shared_and_valid() -> None:
    assert Thresholds() == DEFAULT_THRESHOLDS
