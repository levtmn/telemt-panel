"""Unit tests of ``mtpanel.domain.alerts_rules``: the pure rules of design 9.4.

Every rule has a table (below / exactly at / above each threshold, clearing, unknown data).
There is no clock and no database: ``RuleInput.now`` is an integer.
"""

from __future__ import annotations

import math
import re
from dataclasses import FrozenInstanceError, replace
from typing import Any

import pytest

from mtpanel.db.enums import AlertSeverity
from mtpanel.domain import alerts_rules as ar
from mtpanel.domain.alerts_rules import (
    DEFAULT_THRESHOLDS,
    Finding,
    HostFacts,
    RuleName,
    SuppressReason,
    Thresholds,
    run_rules,
)
from mtpanel.i18n.ru import format_bytes_ru, format_dt_msk
from tests.unit.test_alerts_support import (
    CRIT,
    FAKE_LINK,
    FAKE_SECRET,
    HOUR,
    SYNC_RULES,
    T0,
    WARN,
    entry,
    episode,
    expired_fact,
    make_finding,
    node,
    rule_input,
)

TH = DEFAULT_THRESHOLDS


def verdict(finding: Finding) -> str:
    if finding.condition_met:
        return "met"
    return "undecided" if finding.undecided else "clear"


def judge(rule: str, inp: ar.RuleInput, th: Thresholds = TH) -> list[Finding]:
    return list(ar.RULES[rule](inp, th))


def judge_one(rule: str, inp: ar.RuleInput, th: Thresholds = TH) -> Finding:
    findings = judge(rule, inp, th)
    assert len(findings) == 1, findings
    return findings[0]


# ---------------------------------------------------------------------------
# Subject keys and rule names
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "valid"),
    [
        ("host", True),
        ("node:1", True),
        ("entry:42", True),
        ("user:999999999999999999", True),
        ("node:0", False),
        ("node:01", False),
        ("node:-1", False),
        ("node:", False),
        ("node", False),
        ("host:1", False),
        ("Node:1", False),
        ("node:1\n", False),
        (" node:1", False),
        ("node:1 ", False),
        ("server:1", False),
        ("node:1:2", False),
        ("", False),
        ("node:1000000000000000000", False),
    ],
)
def test_subject_key_convention(key: str, valid: bool) -> None:
    assert ar.is_valid_subject_key(key) is valid


def test_subject_key_rejects_non_strings() -> None:
    assert ar.is_valid_subject_key(None) is False
    assert ar.is_valid_subject_key(1) is False


def test_subject_builders_and_parser_round_trip() -> None:
    assert ar.node_subject(7) == "node:7"
    assert ar.entry_subject(8) == "entry:8"
    assert ar.user_subject(9) == "user:9"
    assert ar.HOST_SUBJECT == "host"
    assert ar.parse_subject_key("node:7") == ("node", 7)
    assert ar.parse_subject_key("entry:8") == ("entry", 8)
    assert ar.parse_subject_key("user:9") == ("user", 9)
    assert ar.parse_subject_key("host") == ("host", None)
    with pytest.raises(ValueError, match="invalid alert subject key"):
        ar.parse_subject_key("nope")


def test_rule_names_registry_is_complete() -> None:
    expected = {
        "node_api_down",
        "node_unreachable",
        "node_not_ready",
        "node_full_poll_failing",
        "node_clock_skew",
        "device_over",
        "proxy_protocol_misconfig",
        "entry_sni_missing",
        "node_conn_capacity",
        "version_drift",
        "backup_failed",
        "backup_stale",
        "disk_low",
        "db_wal_large",
        "notify_failed",
        "expiry_not_enforced",
        *SYNC_RULES,
    }
    assert {name.value for name in RuleName} == expected
    assert set(ar.RULES) == expected
    assert expected == ar.ALL_RULES
    assert (
        frozenset({"backup_failed", "backup_stale", "disk_low", "db_wal_large", "notify_failed"})
        == ar.HOST_RULES
    )


def test_only_device_over_is_silent() -> None:
    assert frozenset({"device_over"}) == ar.NO_NOTIFY_RULES
    assert not ar.rule_notifies("device_over")
    assert all(ar.rule_notifies(rule) for rule in ar.ALL_RULES - {"device_over"})
    assert ar.rule_notifies("some_future_rule")


@pytest.mark.parametrize(
    ("severity", "rank"),
    [(AlertSeverity.INFO, 0), (AlertSeverity.WARNING, 1), (AlertSeverity.CRITICAL, 2)],
)
def test_severity_rank_orders_severities(severity: AlertSeverity, rank: int) -> None:
    assert ar.severity_rank(severity) == rank
    assert ar.severity_rank(severity.value) == rank


def test_severity_rank_rejects_unknown() -> None:
    with pytest.raises(ValueError, match="unknown alert severity"):
        ar.severity_rank("fatal")


# ---------------------------------------------------------------------------
# Finding validation
# ---------------------------------------------------------------------------


def test_finding_is_frozen() -> None:
    finding = make_finding()
    with pytest.raises(FrozenInstanceError):
        finding.title_ru = "x"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"rule": ""}, "rule name"),
        ({"rule": "Node_down"}, "rule name"),
        ({"rule": "1abc"}, "rule name"),
        ({"rule": "a" * 65}, "rule name"),
        ({"subject": "nodes:1"}, "subject key"),
        ({"subject": "node:0"}, "subject key"),
        ({"title": "   "}, "non-empty"),
        ({"title": "я" * 301}, "longer than"),
        ({"pending": -1}, "pending_for_s"),
        ({"clear_checks": 0}, "clear_checks"),
        ({"clear_after": -1}, "clear_after_s"),
        ({"pending": True}, "pending_for_s"),
        ({"clear_checks": 1.5}, "clear_checks"),
        ({"node_id": True}, "node_id"),
    ],
)
def test_finding_rejects_bad_fields(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        make_finding(**changes)


def test_finding_rejects_non_enum_severity_and_bad_details() -> None:
    base = {
        "rule": "node_api_down",
        "subject_key": "node:1",
        "title_ru": "t",
        "condition_met": True,
    }
    with pytest.raises(ValueError, match="AlertSeverity"):
        Finding(severity="critical", details={}, **base)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="mapping with string keys"):
        Finding(severity=CRIT, details=[("a", 1)], **base)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="mapping with string keys"):
        Finding(severity=CRIT, details={1: "x"}, **base)  # type: ignore[arg-type, dict-item]


def test_finding_met_and_undecided_are_exclusive() -> None:
    with pytest.raises(ValueError, match="both met and undecided"):
        make_finding(met=True, undecided=True)


def test_finding_title_at_the_limit_is_accepted() -> None:
    assert len(make_finding(title="я" * 300).title_ru) == 300


def test_finding_defaults() -> None:
    finding = Finding("node_api_down", "node:1", CRIT, "t", {}, True)
    assert finding.pending_for_s == 0
    assert finding.clear_checks == ar.DEFAULT_CLEAR_CHECKS == 2
    assert finding.clear_after_s == 0
    assert finding.undecided is False
    assert finding.node_id is None
    assert finding.suppress is None


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------


def test_default_thresholds_are_the_design_numbers() -> None:
    th = Thresholds()
    assert th == DEFAULT_THRESHOLDS
    assert th.api_down_polls == 3
    assert th.unreachable_polls == 3
    assert th.not_ready_after_s == 5 * 60
    assert th.not_ready_clear_s == 2 * 60
    assert th.clock_skew_warn_s == 10
    assert th.clock_skew_crit_s == 60
    assert th.clock_skew_clear_s == 5
    assert th.conn_capacity_pct == 80
    assert th.conn_capacity_clear_pct == 70
    assert th.version_drift_after_s == 10 * 60
    assert th.backup_stale_after_s == 3 * 3600
    assert th.disk_low_pct == 15
    assert th.wal_large_bytes == 256 * 1024 * 1024
    assert th.proxy_protocol_clear_s == 3600
    assert th.clear_checks == 2


def test_thresholds_from_values_maps_every_key() -> None:
    values = {
        "alerts.api_down_polls": 5,
        "alerts.unreachable_polls": 4,
        "alerts.not_ready_after_s": 600,
        "alerts.not_ready_clear_s": 30,
        "alerts.clock_skew_warn_s": 12.5,
        "alerts.clock_skew_crit_s": 90,
        "alerts.clock_skew_clear_s": 2,
        "alerts.conn_capacity_pct": 90,
        "alerts.conn_capacity_clear_pct": 60,
        "alerts.version_drift_after_s": 1200,
        "alerts.backup_stale_after_s": 7200,
        "alerts.disk_low_pct": 10,
        "alerts.wal_large_bytes": 1000,
        "alerts.proxy_protocol_clear_s": 1800,
        "alerts.clear_checks": 3,
        "alerts.unrelated": "ignored",
    }
    th = Thresholds.from_values(values)
    assert th.api_down_polls == 5
    assert th.unreachable_polls == 4
    assert th.not_ready_after_s == 600
    assert th.not_ready_clear_s == 30
    assert th.clock_skew_warn_s == 12.5
    assert th.clock_skew_crit_s == 90
    assert th.clock_skew_clear_s == 2
    assert th.conn_capacity_pct == 90
    assert th.conn_capacity_clear_pct == 60
    assert th.version_drift_after_s == 1200
    assert th.backup_stale_after_s == 7200
    assert th.disk_low_pct == 10
    assert th.wal_large_bytes == 1000
    assert th.proxy_protocol_clear_s == 1800
    assert th.clear_checks == 3
    assert set(ar.SETTING_KEYS.values()) == set(Thresholds.__dataclass_fields__)
    assert Thresholds.from_values({}) == DEFAULT_THRESHOLDS


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"alerts.api_down_polls": True}, "alerts.api_down_polls"),
        ({"alerts.api_down_polls": "3"}, "alerts.api_down_polls"),
        ({"alerts.api_down_polls": 2.5}, "alerts.api_down_polls"),
        ({"alerts.api_down_polls": 0}, "api_down_polls"),
        ({"alerts.api_down_polls": -1}, "alerts.api_down_polls"),
        ({"alerts.clock_skew_warn_s": math.nan}, "alerts.clock_skew_warn_s"),
        ({"alerts.clock_skew_crit_s": math.inf}, "alerts.clock_skew_crit_s"),
        ({"alerts.clock_skew_warn_s": 3}, "clear < warn < crit"),  # warn <= clear (5)
        ({"alerts.clock_skew_crit_s": 10}, "clear < warn < crit"),  # crit <= warn
        ({"alerts.conn_capacity_clear_pct": 80}, "conn_capacity_clear_pct"),
        ({"alerts.conn_capacity_pct": 101}, "conn_capacity_clear_pct"),
        ({"alerts.disk_low_pct": 101}, "disk_low_pct"),
        ({"alerts.disk_low_pct": 0}, "disk_low_pct"),
        ({"alerts.wal_large_bytes": 0}, "wal_large_bytes"),
        ({"alerts.clear_checks": 0}, "clear_checks"),
    ],
)
def test_thresholds_from_values_rejects_bad_values(values: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Thresholds.from_values(values)


def test_thresholds_boundary_values_that_are_allowed() -> None:
    assert Thresholds(conn_capacity_pct=100).conn_capacity_pct == 100
    assert Thresholds(disk_low_pct=100).disk_low_pct == 100
    assert Thresholds(not_ready_after_s=0).not_ready_after_s == 0
    assert Thresholds(clock_skew_clear_s=0, clock_skew_warn_s=1, clock_skew_crit_s=2)


# ---------------------------------------------------------------------------
# node_api_down
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("streak", "expected"),
    [(0, "clear"), (1, "undecided"), (2, "undecided"), (3, "met"), (4, "met"), (100, "met")],
)
def test_node_api_down_table(streak: int, expected: str) -> None:
    finding = judge_one("node_api_down", rule_input(nodes=(node(1, fast_fail_streak=streak),)))
    assert verdict(finding) == expected
    assert finding.rule == "node_api_down"
    assert finding.subject_key == "node:1"
    assert finding.severity is CRIT
    assert finding.pending_for_s == 0  # "3 consecutive failed fast polls" already is the wait
    assert finding.clear_checks == 2  # "clears after 2 successful"
    assert finding.clear_after_s == 0
    assert finding.node_id == 1
    assert finding.suppress is None


def test_node_api_down_title_and_details() -> None:
    finding = judge_one(
        "node_api_down",
        rule_input(nodes=(node(1, name="fra-1", fast_fail_streak=5, ssh_reachable=True),)),
    )
    assert finding.title_ru == "Узел «fra-1»: API telemt не отвечает (5 опросов подряд)"
    assert finding.details == {
        "Узел": "fra-1",
        "Опросов подряд без ответа": 5,
        "SSH": "доступен",
    }
    assert list(finding.details) == ["Узел", "Опросов подряд без ответа", "SSH"]
    down = judge_one(
        "node_api_down", rule_input(nodes=(node(1, fast_fail_streak=3, ssh_reachable=False),))
    )
    assert down.details["SSH"] == "недоступен"
    untested = judge_one("node_api_down", rule_input(nodes=(node(1, fast_fail_streak=3),)))
    assert untested.details["SSH"] is None
    three = judge_one("node_api_down", rule_input(nodes=(node(1, fast_fail_streak=3),)))
    assert "3 опроса подряд" in three.title_ru
    one = judge_one("node_api_down", rule_input(nodes=(node(1, fast_fail_streak=1),)))
    assert "подряд" not in one.title_ru


def test_node_api_down_follows_the_threshold_setting() -> None:
    th = Thresholds(api_down_polls=5, clear_checks=4)
    four = judge_one("node_api_down", rule_input(nodes=(node(1, fast_fail_streak=4),)), th)
    five = judge_one("node_api_down", rule_input(nodes=(node(1, fast_fail_streak=5),)), th)
    assert verdict(four) == "undecided"
    assert verdict(five) == "met"
    assert five.clear_checks == 4


@pytest.mark.parametrize(
    ("status", "judged"),
    [
        ("active", True),
        ("error", True),
        ("paused", True),
        ("new", False),
        ("provisioning", False),
        ("removed", False),
    ],
)
def test_node_rules_judge_only_monitored_nodes(status: str, judged: bool) -> None:
    inp = rule_input(nodes=(node(1, status=status, fast_fail_streak=9),))
    for rule in ("node_api_down", "node_unreachable", "node_not_ready", "node_clock_skew"):
        assert bool(judge(rule, inp)) is judged, rule


def test_node_rules_emit_one_finding_per_node_in_id_order() -> None:
    inp = rule_input(nodes=(node(3), node(1), node(2)))
    assert [f.subject_key for f in judge("node_api_down", inp)] == ["node:1", "node:2", "node:3"]


def test_node_name_is_shortened_in_titles() -> None:
    long_name = "n" * 200
    finding = judge_one(
        "node_api_down", rule_input(nodes=(node(1, name=long_name, fast_fail_streak=3),))
    )
    assert "n" * 64 not in finding.title_ru.replace("n" * 63 + "…", "")
    assert len(finding.title_ru) < 120
    assert finding.details["Узел"] == "n" * 63 + "…"


# ---------------------------------------------------------------------------
# node_unreachable
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("streak", "ssh", "expected"),
    [
        (0, None, "clear"),  # the API answered
        (0, False, "clear"),  # the API answered: nothing else matters
        (0, True, "clear"),
        (1, True, "clear"),  # TCP:22 answered: any response clears
        (2, False, "undecided"),  # one poll short of the threshold
        (3, False, "met"),  # exactly at the threshold
        (4, False, "met"),
        (3, True, "clear"),  # telemt is down but the host answers: not "unreachable"
        (3, None, "undecided"),  # the TCP check has not been made: unknown
        (1, None, "undecided"),
        (1, False, "undecided"),
    ],
)
def test_node_unreachable_table(streak: int, ssh: bool | None, expected: str) -> None:
    inp = rule_input(nodes=(node(1, fast_fail_streak=streak, ssh_reachable=ssh),))
    finding = judge_one("node_unreachable", inp)
    assert verdict(finding) == expected
    assert finding.rule == "node_unreachable"
    assert finding.subject_key == "node:1"
    assert finding.severity is CRIT
    assert finding.pending_for_s == 0
    assert finding.clear_checks == 1  # "any response"
    assert finding.clear_after_s == 0


def test_node_unreachable_threshold_is_configurable() -> None:
    inp = rule_input(nodes=(node(1, fast_fail_streak=1, ssh_reachable=False),))
    assert verdict(judge_one("node_unreachable", inp)) == "undecided"
    assert verdict(judge_one("node_unreachable", inp, Thresholds(unreachable_polls=1))) == "met"


def test_node_unreachable_title() -> None:
    finding = judge_one(
        "node_unreachable",
        rule_input(nodes=(node(1, name="ams", fast_fail_streak=3, ssh_reachable=False),)),
    )
    assert finding.title_ru == "Узел «ams» недоступен: не отвечают ни API, ни SSH"
    assert finding.details == {
        "Узел": "ams",
        "Опросов подряд без ответа": 3,
        "SSH": "недоступен",
    }


# ---------------------------------------------------------------------------
# node_not_ready
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ready", "expected"), [(False, "met"), (True, "clear"), (None, "undecided")]
)
def test_node_not_ready_table(ready: bool | None, expected: str) -> None:
    finding = judge_one("node_not_ready", rule_input(nodes=(node(1, ready=ready),)))
    assert verdict(finding) == expected
    assert finding.severity is WARN
    assert finding.pending_for_s == 300  # "for more than 5 min"
    assert finding.clear_after_s == 120  # "ready for 2 min"
    assert finding.clear_checks == 1


def test_node_not_ready_thresholds_are_configurable() -> None:
    th = Thresholds(not_ready_after_s=30, not_ready_clear_s=45)
    finding = judge_one("node_not_ready", rule_input(nodes=(node(1, ready=False),)), th)
    assert finding.pending_for_s == 30
    assert finding.clear_after_s == 45


# ---------------------------------------------------------------------------
# node_clock_skew
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("skew", "expected", "severity"),
    [
        (0.0, "clear", WARN),
        (4.99, "clear", WARN),
        (-4.99, "clear", WARN),
        (5.0, "undecided", WARN),  # "clears < 5 s": exactly 5 is not below
        (-5.0, "undecided", WARN),
        (7.5, "undecided", WARN),
        (10.0, "undecided", WARN),  # "> 10 s": exactly 10 is not above
        (-10.0, "undecided", WARN),
        (10.01, "met", WARN),
        (-10.01, "met", WARN),
        (30.0, "met", WARN),
        (60.0, "met", WARN),  # "> 60 s" is critical: exactly 60 is still a warning
        (-60.0, "met", WARN),
        (60.01, "met", CRIT),
        (-60.01, "met", CRIT),
        (3600.0, "met", CRIT),
        (None, "undecided", WARN),
        (math.nan, "undecided", WARN),
        (math.inf, "undecided", WARN),
        (-math.inf, "undecided", WARN),
    ],
)
def test_node_clock_skew_table(skew: float | None, expected: str, severity: AlertSeverity) -> None:
    finding = judge_one("node_clock_skew", rule_input(nodes=(node(1, clock_skew_s=skew),)))
    assert verdict(finding) == expected
    assert finding.rule == "node_clock_skew"
    assert finding.severity is severity
    assert finding.pending_for_s == 0
    assert finding.clear_checks == 2


def test_node_clock_skew_thresholds_are_configurable() -> None:
    th = Thresholds(clock_skew_clear_s=1, clock_skew_warn_s=2, clock_skew_crit_s=3)
    cases = {0.5: ("clear", WARN), 1.0: ("undecided", WARN), 2.0: ("undecided", WARN)}
    cases |= {2.5: ("met", WARN), 3.0: ("met", WARN), 3.5: ("met", CRIT)}
    for skew, (expected, severity) in cases.items():
        finding = judge_one("node_clock_skew", rule_input(nodes=(node(1, clock_skew_s=skew),)), th)
        assert (verdict(finding), finding.severity) == (expected, severity), skew


def test_node_clock_skew_title_and_details() -> None:
    finding = judge_one(
        "node_clock_skew", rule_input(nodes=(node(1, name="fra-1", clock_skew_s=-12.54),))
    )
    assert finding.title_ru == "Узел «fra-1»: часы расходятся с панелью на 12,5 с"
    assert finding.details == {
        "Узел": "fra-1",
        "Расхождение часов (узел минус панель)": "-12,5 с",
    }
    ahead = judge_one("node_clock_skew", rule_input(nodes=(node(1, clock_skew_s=61.04),)))
    assert ahead.details["Расхождение часов (узел минус панель)"] == "+61,0 с"
    assert ahead.title_ru.endswith("на 61,0 с")
    unknown = judge_one("node_clock_skew", rule_input(nodes=(node(1, clock_skew_s=None),)))
    assert " на " not in unknown.title_ru
    assert unknown.details["Расхождение часов (узел минус панель)"] is None
    nan = judge_one("node_clock_skew", rule_input(nodes=(node(1, clock_skew_s=math.nan),)))
    assert nan.details["Расхождение часов (узел минус панель)"] is None


# ---------------------------------------------------------------------------
# node_conn_capacity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("connections", "limit", "expected"),
    [
        (0, 1000, "clear"),
        (699, 1000, "clear"),
        (700, 1000, "undecided"),  # "clears < 70 %": exactly 70 is not below
        (750, 1000, "undecided"),
        (800, 1000, "undecided"),  # "> 80 %": exactly 80 is not above
        (801, 1000, "met"),
        (1000, 1000, "met"),
        (1500, 1000, "met"),  # over the nominal limit is still just "met"
        (None, 1000, "undecided"),
        (500, None, "undecided"),
        (500, 0, "undecided"),
        (500, -1, "undecided"),
        (-1, 1000, "undecided"),
        (80, 100, "undecided"),
        (81, 100, "met"),
        (69, 100, "clear"),
        (70, 100, "undecided"),
    ],
)
def test_node_conn_capacity_table(
    connections: int | None, limit: int | None, expected: str
) -> None:
    inp = rule_input(nodes=(node(1, connections=connections, max_connections=limit),))
    finding = judge_one("node_conn_capacity", inp)
    assert verdict(finding) == expected
    assert finding.severity is WARN
    assert finding.clear_checks == 2
    assert finding.pending_for_s == 0


def test_node_conn_capacity_uses_exact_integer_arithmetic() -> None:
    # 80.0000001 % of a big limit: a float division would round it away, integers do not.
    limit = 10**12
    inp = rule_input(nodes=(node(1, connections=8 * 10**11 + 1, max_connections=limit),))
    assert verdict(judge_one("node_conn_capacity", inp)) == "met"
    inp = rule_input(nodes=(node(1, connections=8 * 10**11, max_connections=limit),))
    assert verdict(judge_one("node_conn_capacity", inp)) == "undecided"


def test_node_conn_capacity_thresholds_are_configurable() -> None:
    th = Thresholds(conn_capacity_pct=50, conn_capacity_clear_pct=40)
    for used, expected in ((39, "clear"), (40, "undecided"), (50, "undecided"), (51, "met")):
        inp = rule_input(nodes=(node(1, connections=used, max_connections=100),))
        assert verdict(judge_one("node_conn_capacity", inp, th)) == expected, used


def test_node_conn_capacity_title_and_details() -> None:
    finding = judge_one(
        "node_conn_capacity",
        rule_input(nodes=(node(1, name="fra-1", connections=4125, max_connections=5000),)),
    )
    assert finding.title_ru == "Узел «fra-1»: занято 82,5 % соединений (4125 из 5000)"
    assert finding.details == {
        "Узел": "fra-1",
        "Соединений сейчас": 4125,
        "Лимит соединений": 5000,
        "Занято": "82,5 %",
    }
    unknown = judge_one(
        "node_conn_capacity", rule_input(nodes=(node(1, connections=None, max_connections=5000),))
    )
    assert unknown.details["Занято"] is None
    assert unknown.title_ru == "Узел «fra-1»: мало свободных соединений"


# ---------------------------------------------------------------------------
# version_drift
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "pinned", "rollout", "expected"),
    [
        ("3.5.11", "3.5.11", False, "clear"),
        ("v3.5.11", "3.5.11", False, "clear"),
        ("3.5.11", "v3.5.11", False, "clear"),
        (" 3.5.11 ", "3.5.11", False, "clear"),
        ("3.5.10", "3.5.11", False, "met"),
        ("3.5.12", "3.5.11", False, "met"),
        ("V3.5.12", "3.5.11", False, "met"),
        ("3.5.11-rc1", "3.5.11", False, "met"),
        ("3.5.12", "3.5.11", True, "undecided"),  # a rollout is running: versions differ on purpose
        ("3.5.11", "3.5.11", True, "undecided"),
        (None, "3.5.11", False, "undecided"),  # unknown version
        ("", "3.5.11", False, "undecided"),
        ("3.5.12", None, False, "clear"),  # nothing pinned: nothing to drift from
        ("3.5.12", "", False, "clear"),
        (None, None, False, "clear"),
        ("3.5.12", None, True, "clear"),
    ],
)
def test_version_drift_table(
    version: str | None, pinned: str | None, rollout: bool, expected: str
) -> None:
    inp = rule_input(nodes=(node(1, version=version),), pinned=pinned, rollout=rollout)
    finding = judge_one("version_drift", inp)
    assert verdict(finding) == expected
    assert finding.severity is WARN
    assert finding.pending_for_s == 600  # "for more than 10 min"
    assert finding.clear_checks == 1  # "match"


def test_version_drift_title_and_details() -> None:
    finding = judge_one(
        "version_drift",
        rule_input(nodes=(node(1, name="fra-1", version="v3.5.10"),), pinned="3.5.11"),
    )
    assert finding.title_ru == "Узел «fra-1»: версия telemt 3.5.10, закреплена 3.5.11"
    assert finding.details == {
        "Узел": "fra-1",
        "Версия на узле": "3.5.10",
        "Закреплённая версия": "3.5.11",
    }
    unknown = judge_one("version_drift", rule_input(nodes=(node(1),)))
    assert unknown.details["Версия на узле"] is None
    assert unknown.details["Закреплённая версия"] is None


def test_version_drift_wait_follows_the_setting() -> None:
    finding = judge_one(
        "version_drift",
        rule_input(nodes=(node(1, version="1"),), pinned="2"),
        Thresholds(version_drift_after_s=42),
    )
    assert finding.pending_for_s == 42


# ---------------------------------------------------------------------------
# entry_sni_missing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tls_domain", "domains", "expected"),
    [
        ("www.example.com", frozenset({"www.example.com"}), "clear"),
        ("www.example.com", frozenset({"a.org", "www.example.com"}), "clear"),
        ("WWW.Example.COM", frozenset({"www.example.com"}), "clear"),
        ("www.example.com.", frozenset({"www.example.com"}), "clear"),
        ("www.example.com", frozenset({"WWW.EXAMPLE.COM."}), "clear"),
        (" www.example.com ", frozenset({"www.example.com"}), "clear"),
        ("www.example.com", frozenset({"example.com"}), "met"),  # a parent domain is not a match
        ("www.example.com", frozenset({"www.example.com.evil"}), "met"),
        ("www.example.com", frozenset(), "met"),  # the node has no domains at all
        ("www.example.com", None, "undecided"),  # the config has not been fetched
    ],
)
def test_entry_sni_missing_table(
    tls_domain: str, domains: frozenset[str] | None, expected: str
) -> None:
    inp = rule_input(
        nodes=(node(1, censorship_domains=domains),),
        entries=(entry(5, 1, tls_domain=tls_domain),),
    )
    finding = judge_one("entry_sni_missing", inp)
    assert verdict(finding) == expected
    assert finding.subject_key == "entry:5"
    assert finding.severity is CRIT
    assert finding.pending_for_s == 0
    assert finding.clear_checks == 1  # "fixed"
    assert finding.node_id == 1


def test_entry_sni_missing_title_and_details() -> None:
    inp = rule_input(
        nodes=(node(1, name="fra-1", censorship_domains=frozenset({"other.org"})),),
        entries=(entry(5, 1, label="Прямой", tls_domain="www.example.com"),),
    )
    finding = judge_one("entry_sni_missing", inp)
    assert (
        finding.title_ru
        == "Точка входа «Прямой»: домен www.example.com не разрешён на узле «fra-1»"
    )
    assert finding.details == {
        "Точка входа": "Прямой",
        "Узел": "fra-1",
        "Домен TLS": "www.example.com",
    }


def test_entry_rules_skip_entries_of_unknown_or_unmonitored_nodes() -> None:
    entries = (entry(5, 9), entry(6, 2), entry(7, 1))
    nodes = (node(1, censorship_domains=frozenset()), node(2, status="provisioning"))
    findings = judge("entry_sni_missing", rule_input(nodes=nodes, entries=entries))
    assert [f.subject_key for f in findings] == ["entry:7"]


def test_entry_findings_are_sorted_by_entry_id() -> None:
    inp = rule_input(
        nodes=(node(1, censorship_domains=frozenset()),),
        entries=(entry(9, 1), entry(3, 1), entry(5, 1)),
    )
    assert [f.subject_key for f in judge("entry_sni_missing", inp)] == [
        "entry:3",
        "entry:5",
        "entry:9",
    ]


# ---------------------------------------------------------------------------
# proxy_protocol_misconfig
# ---------------------------------------------------------------------------


def mirror(entry_id: int = 5, node_id: int = 1, ip: str | None = "10.0.0.5") -> Any:
    return entry(entry_id, node_id, kind="mirror", label="Зеркало", mirror_source_ip=ip)


@pytest.mark.parametrize(
    ("seen", "expected"),
    [
        (frozenset({"10.0.0.5"}), "met"),
        (frozenset({"10.0.0.5", "1.2.3.4"}), "met"),
        (frozenset({"10.0.0.6"}), "clear"),
        (frozenset(), "clear"),
        (None, "undecided"),  # the active-IP poll failed: unknown
    ],
)
def test_proxy_protocol_misconfig_table(seen: frozenset[str] | None, expected: str) -> None:
    inp = rule_input(nodes=(node(1, mirror_ips_seen=seen),), entries=(mirror(),))
    finding = judge_one("proxy_protocol_misconfig", inp)
    assert verdict(finding) == expected
    assert finding.subject_key == "entry:5"
    assert finding.severity is WARN
    assert finding.pending_for_s == 0
    assert finding.clear_after_s == 3600  # "1 h without repeats"
    assert finding.clear_checks == 1
    assert finding.node_id == 1


def test_proxy_protocol_misconfig_only_judges_mirrors_with_a_source_ip() -> None:
    entries = (
        entry(1, 1, kind="direct", mirror_source_ip="10.0.0.5"),
        mirror(2, 1, ip=None),
        mirror(3, 1),
    )
    inp = rule_input(nodes=(node(1, mirror_ips_seen=frozenset({"10.0.0.5"})),), entries=entries)
    assert [f.subject_key for f in judge("proxy_protocol_misconfig", inp)] == ["entry:3"]


def test_proxy_protocol_misconfig_uses_the_mirrors_own_node() -> None:
    nodes = (node(1, mirror_ips_seen=frozenset({"10.0.0.5"})), node(2, mirror_ips_seen=frozenset()))
    inp = rule_input(nodes=nodes, entries=(mirror(5, 1), mirror(6, 2)))
    verdicts = {f.subject_key: verdict(f) for f in judge("proxy_protocol_misconfig", inp)}
    assert verdicts == {"entry:5": "met", "entry:6": "clear"}


def test_proxy_protocol_misconfig_clear_time_follows_the_setting() -> None:
    inp = rule_input(nodes=(node(1),), entries=(mirror(),))
    finding = judge_one("proxy_protocol_misconfig", inp, Thresholds(proxy_protocol_clear_s=90))
    assert finding.clear_after_s == 90


def test_proxy_protocol_misconfig_title_and_details() -> None:
    inp = rule_input(
        nodes=(node(1, name="fra-1", mirror_ips_seen=frozenset({"10.0.0.5"})),),
        entries=(mirror(),),
    )
    finding = judge_one("proxy_protocol_misconfig", inp)
    assert finding.title_ru == (
        "Зеркало «Зеркало» (e5.example.org): адрес зеркала среди активных IP,"
        " PROXY protocol не работает"
    )
    assert finding.details == {
        "Точка входа": "Зеркало",
        "Узел": "fra-1",
        "Адрес зеркала": "10.0.0.5",
    }


# ---------------------------------------------------------------------------
# device_over
# ---------------------------------------------------------------------------


def test_device_over_open_episode_is_met() -> None:
    finding = judge_one("device_over", rule_input(episodes=(episode(7, max_sustained=3),)))
    assert verdict(finding) == "met"
    assert finding.subject_key == "user:7"
    assert finding.severity is WARN
    assert finding.pending_for_s == 0
    assert finding.clear_checks == 1  # "episode closed"
    assert finding.node_id is None
    assert finding.title_ru == "Пользователь «user7»: устойчиво 3 устройства при лимите 2"
    assert finding.details == {
        "Пользователь": "user7",
        "Лимит устройств": 2,
        "Устройств не менее 10 мин": 3,
        "С": format_dt_msk(T0),
    }


def test_device_over_closed_episode_is_clear() -> None:
    finding = judge_one("device_over", rule_input(episodes=(episode(7, ended_at=T0 + 5),)))
    assert verdict(finding) == "clear"
    assert finding.subject_key == "user:7"


@pytest.mark.parametrize(
    ("count", "word"),
    [
        (1, "устройство"),
        (2, "устройства"),
        (4, "устройства"),
        (5, "устройств"),
        (11, "устройств"),
        (21, "устройство"),
    ],
)
def test_device_over_pluralises_devices(count: int, word: str) -> None:
    finding = judge_one(
        "device_over", rule_input(episodes=(episode(1, max_sustained=count, allowed=0),))
    )
    assert f"устойчиво {count} {word} при лимите 0" in finding.title_ru


def test_device_over_open_episode_wins_over_closed_ones_of_the_same_user() -> None:
    episodes = (
        episode(7, started_at=T0 - 9000, ended_at=T0 - 5000, max_sustained=9),
        episode(7, started_at=T0, max_sustained=3),
    )
    finding = judge_one("device_over", rule_input(episodes=episodes))
    assert verdict(finding) == "met"
    assert finding.details["Устройств не менее 10 мин"] == 3


def test_device_over_keeps_the_newest_of_several_open_episodes() -> None:
    episodes = (
        episode(7, started_at=T0, max_sustained=3),
        episode(7, started_at=T0 + 9, max_sustained=4),
    )
    finding = judge_one("device_over", rule_input(episodes=episodes))
    assert finding.details["С"] == format_dt_msk(T0 + 9)
    assert finding.details["Устройств не менее 10 мин"] == 4


def test_device_over_one_finding_per_user_sorted() -> None:
    episodes = (episode(9), episode(2, ended_at=T0 + 1), episode(5))
    findings = judge("device_over", rule_input(episodes=episodes))
    assert [(f.subject_key, verdict(f)) for f in findings] == [
        ("user:2", "clear"),
        ("user:5", "met"),
        ("user:9", "met"),
    ]


def test_device_over_with_no_episodes_has_no_findings() -> None:
    assert judge("device_over", rule_input()) == []


# ---------------------------------------------------------------------------
# Host rules
# ---------------------------------------------------------------------------

GIB = 1024**3
MIB = 1024**2


@pytest.mark.parametrize(
    ("total", "free", "expected"),
    [
        (1000, 1000, "clear"),
        (1000, 151, "clear"),
        (1000, 150, "clear"),  # "< 15 %": exactly 15 % is fine
        (1000, 149, "met"),
        (1000, 0, "met"),
        (100 * GIB, 15 * GIB, "clear"),
        (100 * GIB, 15 * GIB - 1, "met"),
        (None, 100, "undecided"),
        (1000, None, "undecided"),
        (0, 0, "undecided"),
        (-5, 1, "undecided"),
        (1000, 1001, "undecided"),  # free > total: garbage in
        (1000, -1, "undecided"),
    ],
)
def test_disk_low_table(total: int | None, free: int | None, expected: str) -> None:
    host = HostFacts(disk_total_bytes=total, disk_free_bytes=free)
    finding = judge_one("disk_low", rule_input(host=host))
    assert verdict(finding) == expected
    assert finding.rule == "disk_low"
    assert finding.subject_key == "host"
    assert finding.severity is WARN
    assert finding.pending_for_s == 0
    assert finding.clear_checks == 2


def test_disk_low_threshold_is_configurable_and_title_is_informative() -> None:
    host = HostFacts(disk_total_bytes=1000 * MIB, disk_free_bytes=190 * MIB)
    assert verdict(judge_one("disk_low", rule_input(host=host))) == "clear"
    finding = judge_one("disk_low", rule_input(host=host), Thresholds(disk_low_pct=20))
    assert verdict(finding) == "met"
    assert finding.title_ru == (
        f"Мало места на диске: свободно 19,0 % ({format_bytes_ru(190 * MIB)})"
    )
    assert finding.details == {
        "Свободно": f"{format_bytes_ru(190 * MIB)} (19,0 %)",
        "Всего": format_bytes_ru(1000 * MIB),
    }


@pytest.mark.parametrize(
    ("wal", "expected"),
    [
        (0, "clear"),
        (256 * MIB - 1, "clear"),
        (256 * MIB, "clear"),  # "> 256 MB": exactly the limit is fine
        (256 * MIB + 1, "met"),
        (10 * GIB, "met"),
        (None, "undecided"),
    ],
)
def test_db_wal_large_table(wal: int | None, expected: str) -> None:
    finding = judge_one("db_wal_large", rule_input(host=HostFacts(wal_bytes=wal)))
    assert verdict(finding) == expected
    assert finding.subject_key == "host"
    assert finding.severity is WARN
    assert finding.pending_for_s == 0
    assert finding.clear_checks == 2


def test_db_wal_large_limit_follows_the_setting_and_title() -> None:
    finding = judge_one(
        "db_wal_large",
        rule_input(host=HostFacts(wal_bytes=2 * MIB)),
        Thresholds(wal_large_bytes=MIB),
    )
    assert verdict(finding) == "met"
    assert "2" in finding.title_ru
    assert "МБ" in finding.title_ru
    assert finding.details == {
        "Размер WAL": format_bytes_ru(2 * MIB),
        "Порог": format_bytes_ru(MIB),
    }


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("failed", "met"),
        ("ok", "clear"),
        (None, "undecided"),
        ("running", "undecided"),
        ("", "undecided"),
    ],
)
def test_backup_failed_table(status: str | None, expected: str) -> None:
    host = HostFacts(
        last_backup_status=status, last_backup_kind="hourly", last_backup_finished_at=T0
    )
    finding = judge_one("backup_failed", rule_input(host=host))
    assert verdict(finding) == expected
    assert finding.subject_key == "host"
    assert finding.severity is WARN
    assert finding.clear_checks == 1  # "ok"
    assert finding.pending_for_s == 0
    assert finding.details == {"Тип копии": "почасовая", "Завершена": format_dt_msk(T0)}


@pytest.mark.parametrize(
    ("age_s", "expected"),
    [
        (0, "clear"),
        (3 * HOUR - 1, "clear"),
        (3 * HOUR, "clear"),  # "> 3 h": exactly 3 h is fine
        (3 * HOUR + 1, "met"),
        (10 * HOUR, "met"),
    ],
)
def test_backup_stale_age_table(age_s: int, expected: str) -> None:
    host = HostFacts(last_backup_uploaded_at=T0 - age_s)
    finding = judge_one("backup_stale", rule_input(T0, host=host))
    assert verdict(finding) == expected
    assert finding.subject_key == "host"
    assert finding.severity is CRIT
    assert finding.pending_for_s == 0
    assert finding.clear_checks == 1  # "ok"
    assert finding.details == {
        "Последняя загрузка": format_dt_msk(T0 - age_s),
        "Прошло": f"{age_s // 3600} ч",
    }


@pytest.mark.parametrize(
    ("uploaded", "baseline", "enabled", "expected"),
    [
        (None, None, True, "undecided"),  # nothing to measure from
        (None, T0 - 3 * HOUR, True, "clear"),  # fresh install: within the grace period
        (None, T0 - 3 * HOUR - 1, True, "met"),  # never uploaded and past the grace period
        (
            T0 - 100,
            T0 - 9 * HOUR,
            True,
            "clear",
        ),  # the baseline matters only before the first upload
        (T0 - 4 * HOUR, T0 - 10, True, "met"),  # an old upload is stale whatever the baseline says
        (None, None, False, "clear"),  # uploads switched off: the rule does not apply
        (T0 - 9 * HOUR, None, False, "clear"),
    ],
)
def test_backup_stale_reference_table(
    uploaded: int | None, baseline: int | None, enabled: bool, expected: str
) -> None:
    host = HostFacts(
        last_backup_uploaded_at=uploaded,
        backup_baseline_at=baseline,
        backup_upload_enabled=enabled,
    )
    assert verdict(judge_one("backup_stale", rule_input(T0, host=host))) == expected


def test_backup_stale_titles() -> None:
    stale = judge_one(
        "backup_stale", rule_input(T0, host=HostFacts(last_backup_uploaded_at=T0 - 3 * HOUR - 1))
    )
    assert stale.title_ru == "Резервная копия не загружалась уже 3 ч"
    never = judge_one(
        "backup_stale", rule_input(T0, host=HostFacts(backup_baseline_at=T0 - 5 * HOUR))
    )
    assert never.title_ru == "Резервные копии ещё ни разу не загружались"
    assert never.details == {"Последняя загрузка": "ни разу", "Прошло": "5 ч"}


def test_backup_stale_threshold_is_configurable() -> None:
    host = HostFacts(last_backup_uploaded_at=T0 - 61)
    assert verdict(judge_one("backup_stale", rule_input(T0, host=host))) == "clear"
    assert (
        verdict(
            judge_one(
                "backup_stale", rule_input(T0, host=host), Thresholds(backup_stale_after_s=60)
            )
        )
        == "met"
    )


@pytest.mark.parametrize(
    ("count", "expected"), [(0, "clear"), (1, "met"), (5, "met"), (None, "undecided")]
)
def test_notify_failed_table(count: int | None, expected: str) -> None:
    finding = judge_one("notify_failed", rule_input(host=HostFacts(failed_notifications=count)))
    assert verdict(finding) == expected
    assert finding.subject_key == "host"
    assert finding.severity is WARN
    assert finding.clear_checks == 2
    assert finding.details == {"Не доставлено": count}
    if expected == "met":
        assert finding.title_ru == f"Не удалось доставить уведомления: {count}"


@pytest.mark.parametrize("rule", sorted(ar.HOST_RULES))
def test_host_rules_need_host_facts(rule: str) -> None:
    assert judge(rule, rule_input(host=None)) == []


# ---------------------------------------------------------------------------
# run_rules: suppression, coverage, determinism
# ---------------------------------------------------------------------------


def test_paused_node_findings_are_suppressed() -> None:
    inp = rule_input(
        nodes=(node(1, status="paused", fast_fail_streak=9), node(2, fast_fail_streak=9)),
        entries=(entry(5, 1),),
    )
    run = run_rules(inp)
    by_subject = {(f.rule, f.subject_key): f.suppress for f in run.findings}
    assert by_subject[("node_api_down", "node:1")] is SuppressReason.PAUSED
    assert by_subject[("node_api_down", "node:2")] is None
    assert by_subject[("entry_sni_missing", "entry:5")] is SuppressReason.PAUSED


@pytest.mark.parametrize(
    ("until", "suppressed"),
    [(T0 + 1, True), (T0 + 3600, True), (T0, False), (T0 - 1, False), (None, False)],
)
def test_maintenance_window_is_half_open(until: int | None, suppressed: bool) -> None:
    inp = rule_input(T0, nodes=(node(1, maintenance_until=until, fast_fail_streak=9),))
    run = run_rules(inp, only={"node_api_down"})
    (finding,) = run.findings
    assert (finding.suppress is SuppressReason.MAINTENANCE) is suppressed
    assert finding.suppress in (None, SuppressReason.MAINTENANCE)


def test_paused_wins_over_maintenance() -> None:
    inp = rule_input(T0, nodes=(node(1, status="paused", maintenance_until=T0 + 99),))
    assert all(f.suppress is SuppressReason.PAUSED for f in run_rules(inp).findings)


def test_suppression_keeps_every_other_field() -> None:
    inp = rule_input(T0, nodes=(node(1, status="paused", fast_fail_streak=9, name="x"),))
    plain = judge_one("node_api_down", inp)
    (suppressed,) = run_rules(inp, only={"node_api_down"}).findings
    assert suppressed == replace(plain, suppress=SuppressReason.PAUSED)


def test_suppression_does_not_touch_host_and_user_findings() -> None:
    inp = rule_input(
        nodes=(node(1, status="paused"),),
        episodes=(episode(1),),
        host=HostFacts(failed_notifications=2, wal_bytes=0),
    )
    run = run_rules(inp)
    for finding in run.findings:
        if finding.subject_key == "host" or finding.subject_key.startswith("user:"):
            assert finding.suppress is None, finding.rule


def test_run_rules_covers_everything_with_host_facts() -> None:
    run = run_rules(rule_input(host=HostFacts()))
    assert run.covered == ar.ALL_RULES


def test_run_rules_without_host_facts_does_not_cover_host_rules() -> None:
    run = run_rules(rule_input(nodes=(node(1),)))
    assert run.covered == ar.ALL_RULES - ar.HOST_RULES
    assert all(f.subject_key != "host" for f in run.findings)


def test_run_rules_only_restricts_findings_and_coverage() -> None:
    inp = rule_input(nodes=(node(1, fast_fail_streak=9, ready=False),), host=HostFacts(wal_bytes=1))
    run = run_rules(inp, only=["node_api_down", "db_wal_large"])
    assert run.covered == {"node_api_down", "db_wal_large"}
    assert {f.rule for f in run.findings} == {"node_api_down", "db_wal_large"}


def test_run_rules_rejects_unknown_rule_names() -> None:
    with pytest.raises(ValueError, match="unknown alert rules"):
        run_rules(rule_input(), only={"node_api_down", "nope"})


def test_run_rules_output_is_sorted_and_deterministic() -> None:
    inp = rule_input(
        nodes=(node(2, fast_fail_streak=9), node(1, fast_fail_streak=9)),
        entries=(entry(3, 1), entry(1, 1)),
        episodes=(episode(5), episode(2)),
        host=HostFacts(wal_bytes=1),
    )
    first = run_rules(inp)
    assert first == run_rules(inp)
    keys = [(f.rule, f.subject_key) for f in first.findings]
    assert keys == sorted(keys)
    assert len(keys) == len(set(keys))


def test_run_rules_thresholds_are_passed_through() -> None:
    inp = rule_input(nodes=(node(1, fast_fail_streak=2),))
    assert verdict(run_rules(inp, only={"node_api_down"}).findings[0]) == "undecided"
    custom = run_rules(inp, Thresholds(api_down_polls=2), only={"node_api_down"})
    assert verdict(custom.findings[0]) == "met"


def test_empty_input_yields_no_findings() -> None:
    run = run_rules(rule_input())
    assert run.findings == ()
    assert run.covered == ar.ALL_RULES - ar.HOST_RULES


# ---------------------------------------------------------------------------
# Titles and details are Russian, short and secret-free
# ---------------------------------------------------------------------------

_HEX32 = re.compile(r"[0-9a-fA-F]{32}")
_FORBIDDEN = (
    "secret",
    "token",
    "api_auth",
    "password",
    "ee" + FAKE_SECRET,
    "tg://",
    "https://t.me",
)


def rich_input() -> ar.RuleInput:
    """Every rule fires on this input; node names, labels and users are ordinary text."""
    nodes = (
        node(
            1,
            name="fra-1",
            fast_fail_streak=9,
            ssh_reachable=False,
            ready=False,
            version="3.5.10",
            clock_skew_s=75.0,
            connections=900,
            max_connections=1000,
            censorship_domains=frozenset({"other.org"}),
            mirror_ips_seen=frozenset({"10.0.0.5"}),
        ),
        # answers the fast poll, but the full poll has not succeeded for two hours
        node(2, name="fra-2", full_poll_ok_at=T0 - 2 * HOUR, full_poll_error="full:http_500"),
    )
    return rule_input(
        T0,
        nodes=nodes,
        entries=(entry(1, 1, tls_domain="www.example.com"), mirror(2, 1)),
        episodes=(episode(3, username="vasya"),),
        host=HostFacts(
            disk_total_bytes=100,
            disk_free_bytes=1,
            wal_bytes=10 * GIB,
            last_backup_status="failed",
            last_backup_kind="hourly",
            last_backup_finished_at=T0 - 10,
            last_backup_uploaded_at=T0 - 9 * HOUR,
            failed_notifications=3,
        ),
        pinned="3.5.11",
        expired=(expired_fact(4, 2),),
    )


def test_every_rule_fires_on_the_rich_input() -> None:
    run = run_rules(rich_input())
    firing = {f.rule for f in run.findings if f.condition_met}
    assert firing == ar.ALL_RULES - SYNC_RULES  # the sync rules: test_alerts_sync_rules.py


def test_titles_and_details_contain_no_secret_material() -> None:
    for finding in run_rules(rich_input()).findings:
        text = finding.title_ru + repr(dict(finding.details))
        assert _HEX32.search(text) is None, finding.rule
        lowered = text.lower()
        for word in _FORBIDDEN:
            assert word not in lowered, (finding.rule, word)
        assert FAKE_LINK not in text


def test_titles_are_russian_and_short() -> None:
    for finding in run_rules(rich_input()).findings:
        assert re.search("[А-Яа-яЁё]", finding.title_ru), finding.rule
        assert len(finding.title_ru) <= 200, finding.rule
        assert "\n" not in finding.title_ru


def test_details_are_json_friendly() -> None:
    import json

    for finding in run_rules(rich_input()).findings:
        json.dumps(dict(finding.details), allow_nan=False)


def test_details_are_russian_display_data() -> None:
    """The admin messages print ``label: value`` lines, so labels and values must read well."""
    from mtpanel.domain import audit

    seen_rules = set()
    for finding in run_rules(rich_input()).findings:
        seen_rules.add(finding.rule)
        assert finding.details, finding.rule
        for label, value in finding.details.items():
            assert label, finding.rule
            assert label.strip() == label, (finding.rule, label)
            assert re.search("[А-Яа-яЁё]", label) or label == "SSH", (finding.rule, label)
            # numbers and ready-made strings only: a bool or a float would print as True / 1.5
            assert value is None or type(value) in {int, str}, (finding.rule, label, value)
            if isinstance(value, str):
                assert value, (finding.rule, label)
                assert value.strip() == value, (finding.rule, label)
                assert "\n" not in value
        # the secret masker is a no-op on them: nothing here looks sensitive to it
        assert audit.mask_secrets(dict(finding.details)) == dict(finding.details), finding.rule
    # panel_clock_skew is only judged when a sync state is supplied (test_alerts_sync_rules.py)
    assert seen_rules == ar.ALL_RULES - {"panel_clock_skew"}


@pytest.mark.parametrize(
    ("kind", "label"),
    [
        ("hourly", "почасовая"),
        ("daily", "ежедневная"),
        ("pre_upgrade", "перед обновлением"),
        ("hostconf", "настройки сервера"),
        ("surprise", "surprise"),  # a kind this code does not know is shown as it is
        (None, None),
    ],
)
def test_backup_failed_names_the_kind_in_russian(kind: str | None, label: str | None) -> None:
    host = HostFacts(last_backup_status="failed", last_backup_kind=kind)
    finding = judge_one("backup_failed", rule_input(host=host))
    assert finding.details["Тип копии"] == label
    assert finding.details["Завершена"] is None


def test_an_unknown_backup_kind_is_shortened() -> None:
    host = HostFacts(last_backup_status="failed", last_backup_kind="k" * 200)
    finding = judge_one("backup_failed", rule_input(host=host))
    assert finding.details["Тип копии"] == "k" * 63 + "…"


def test_details_keep_the_order_of_the_message_lines() -> None:
    inp = rule_input(
        nodes=(node(1, connections=900, max_connections=1000, version="1", fast_fail_streak=3),),
        pinned="2",
        host=HostFacts(
            disk_total_bytes=100, disk_free_bytes=1, wal_bytes=2**30, failed_notifications=1
        ),
    )
    orders = {f.rule: list(f.details) for f in run_rules(inp).findings if f.condition_met}
    assert orders["node_conn_capacity"] == [
        "Узел",
        "Соединений сейчас",
        "Лимит соединений",
        "Занято",
    ]
    assert orders["version_drift"] == ["Узел", "Версия на узле", "Закреплённая версия"]
    assert orders["disk_low"] == ["Свободно", "Всего"]
    assert orders["db_wal_large"] == ["Размер WAL", "Порог"]
