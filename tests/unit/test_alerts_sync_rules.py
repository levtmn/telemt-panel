# ruff: noqa: PT018, E501  (compound asserts keep the failing operand readable; divider lines)
"""The eight M3 sync rules (design 9.4): verdicts, severities, lifecycle numbers, boundaries."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from mtpanel.db.enums import AlertSeverity
from mtpanel.domain import alerts_rules as ar
from mtpanel.domain.alerts_rules import (
    DEFAULT_THRESHOLDS,
    NodeFacts,
    RuleInput,
    SyncState,
    node_subject,
)

NOW = 1_800_000_000
TH = DEFAULT_THRESHOLDS


def node(**kw: Any) -> NodeFacts:
    base: dict[str, Any] = {
        "node_id": 1,
        "name": "alpha",
        "status": "active",
        "mode": "managed",
        "full_poll_ok_at": NOW - 60,
        "auth_rejected": False,
        "sync_error_pairs": 0,
        "drift_pairs": 0,
        "not_writable": False,
        "unknown_users": 0,
        "runtime_lag_users": 0,
        "secret_unobservable_users": 0,
    }
    base.update(kw)
    return NodeFacts(**base)


def judge(rule: str, *nodes: NodeFacts, sync: SyncState | None = None) -> list[ar.Finding]:
    inp = RuleInput(now=NOW, nodes=tuple(nodes), sync=sync)
    return list(ar.RULES[rule](inp, TH))


def one(rule: str, n: NodeFacts) -> ar.Finding:
    (finding,) = [f for f in judge(rule, n) if f.subject_key == node_subject(n.node_id)]
    return finding


def test_registry_and_names() -> None:
    names = {
        "sync_paused_mass_change",
        "panel_clock_skew",
        "sync_error",
        "node_drift",
        "node_not_writable",
        "node_unknown_users",
        "node_api_auth",
        "node_runtime_lag",
        "secret_unobservable",
    }
    assert names <= set(ar.RULES) and names <= ar.ALL_RULES
    assert not names & ar.HOST_RULES
    assert all(ar.rule_notifies(n) for n in names)


SEVERITY = {
    "sync_paused_mass_change": AlertSeverity.CRITICAL,
    "sync_error": AlertSeverity.WARNING,
    "node_drift": AlertSeverity.INFO,
    "node_not_writable": AlertSeverity.CRITICAL,
    "node_unknown_users": AlertSeverity.WARNING,
    "node_api_auth": AlertSeverity.CRITICAL,
    "node_runtime_lag": AlertSeverity.WARNING,
    "secret_unobservable": AlertSeverity.WARNING,
}
BAD = {
    "sync_paused_mass_change": {"sync_paused": True, "sync_paused_reason": "mass_delete"},
    "sync_error": {"sync_error_pairs": 2, "sync_error_class": "bad_request"},
    "node_drift": {"drift_pairs": 3},
    "node_not_writable": {"not_writable": True},
    "node_unknown_users": {"unknown_users": 2, "unknown_names": ("a", "b")},
    "node_api_auth": {"auth_rejected": True},
    "node_runtime_lag": {"runtime_lag_users": 1},
    "secret_unobservable": {"secret_unobservable_users": 4},
}


@pytest.mark.parametrize("rule", sorted(BAD))
def test_met_and_clear_and_severity(rule: str) -> None:
    bad = one(rule, node(**BAD[rule]))
    good = one(rule, node())
    assert bad.condition_met and not bad.undecided
    assert not good.condition_met and not good.undecided
    assert bad.severity is SEVERITY[rule] is good.severity
    assert bad.rule == rule and bad.node_id == 1 and bad.subject_key == "node:1"
    assert ("alpha" in bad.title_ru and bad.title_ru != good.title_ru) or rule == "node_api_auth"
    assert bad.pending_for_s == 0


@pytest.mark.parametrize(
    ("rule", "clear_checks"),
    [
        ("sync_paused_mass_change", 1),
        ("sync_error", 2),
        ("node_drift", 2),
        ("node_not_writable", 2),
        ("node_unknown_users", 2),
        ("node_api_auth", 2),
        ("node_runtime_lag", 2),
        ("secret_unobservable", 2),
    ],
)
def test_lifecycle_numbers(rule: str, clear_checks: int) -> None:
    assert one(rule, node(**BAD[rule])).clear_checks == clear_checks
    th = replace(TH, clear_checks=5)
    inp = RuleInput(now=NOW, nodes=(node(**BAD[rule]),))
    got = ar.RULES[rule](inp, th)[0].clear_checks
    assert got == (1 if rule == "sync_paused_mass_change" else 5)


@pytest.mark.parametrize(
    "reason", ["mass_delete", "mass_disable", "switch_mismatch", "switch_failed", None, "x"]
)
def test_pause_reasons_are_worded(reason: str | None) -> None:
    finding = one("sync_paused_mass_change", node(sync_paused=True, sync_paused_reason=reason))
    assert finding.condition_met
    assert "остановлена" in finding.title_ru
    if reason == "mass_delete":
        assert "удаление" in finding.title_ru
    if reason == "mass_disable":
        assert "отключение" in finding.title_ru
    assert finding.details["Причина"]


def test_global_pause_is_a_host_finding() -> None:
    found = judge("sync_paused_mass_change", node(), sync=SyncState(global_paused=True))
    host = [f for f in found if f.subject_key == "host"]
    assert len(host) == 1 and host[0].condition_met and host[0].severity is AlertSeverity.CRITICAL
    quiet = judge("sync_paused_mass_change", node(), sync=SyncState())
    assert [f.condition_met for f in quiet if f.subject_key == "host"] == [False]
    assert [f.subject_key for f in judge("sync_paused_mass_change", node())] == ["node:1"]


# --- node_api_auth ---------------------------------------------------------------------------------


def test_api_auth_undecided_cases() -> None:
    assert one("node_api_auth", node(auth_rejected=None)).undecided
    down = one("node_api_auth", node(auth_rejected=False, fast_fail_streak=3))
    assert down.undecided and not down.condition_met  # an unreachable node says nothing
    rejected_and_down = one("node_api_auth", node(auth_rejected=True, fast_fail_streak=3))
    assert rejected_and_down.condition_met


# --- sync_error ------------------------------------------------------------------------------------


def test_sync_error_switch_failure_and_observe_mode() -> None:
    failed = one(
        "sync_error", node(mode="observe", sync_error_pairs=None, switch_failure="read_only")
    )
    assert failed.condition_met and "переход" in failed.title_ru
    assert failed.details["Переход в управление"] == "отменён"
    quiet = one("sync_error", node(mode="observe", sync_error_pairs=None))
    assert not quiet.condition_met and not quiet.undecided
    unknown = one("sync_error", node(mode="managed", sync_error_pairs=None))
    assert unknown.undecided


@pytest.mark.parametrize("pairs", [0, 1, 2])
def test_sync_error_threshold(pairs: int) -> None:
    assert one("sync_error", node(sync_error_pairs=pairs)).condition_met is (pairs > 0)


def test_sync_error_details_use_the_fixed_vocabulary() -> None:
    finding = one("sync_error", node(sync_error_pairs=1, sync_error_class="conflict"))
    assert "409" in str(finding.details["Ошибка"])
    weird = one("sync_error", node(sync_error_pairs=1, sync_error_class="<script>"))
    assert weird.details["Ошибка"] is None


# --- node_drift ------------------------------------------------------------------------------------


def test_drift_unknown_is_undecided_and_counted_in_title() -> None:
    assert one("node_drift", node(drift_pairs=None)).undecided
    assert "3" in one("node_drift", node(drift_pairs=3)).title_ru


# --- the full-poll based rules ---------------------------------------------------------------------


@pytest.mark.parametrize("rule", ["node_unknown_users", "node_runtime_lag", "secret_unobservable"])
@pytest.mark.parametrize(
    ("age", "fresh"),
    [(0, True), (900, True), (901, False), (5000, False)],
)
def test_full_poll_freshness_boundary(rule: str, age: int, fresh: bool) -> None:
    finding = one(rule, node(full_poll_ok_at=NOW - age, **BAD[rule]))
    assert finding.condition_met is fresh
    assert finding.undecided is (not fresh)


@pytest.mark.parametrize("rule", ["node_unknown_users", "node_runtime_lag", "secret_unobservable"])
def test_unknown_count_is_undecided(rule: str) -> None:
    field = {
        "node_unknown_users": "unknown_users",
        "node_runtime_lag": "runtime_lag_users",
        "secret_unobservable": "secret_unobservable_users",
    }[rule]
    assert one(rule, node(**{field: None})).undecided


def test_unknown_names_are_shortened_and_limited() -> None:
    names = tuple(f"{'n' * 80}{i}" for i in range(9))
    finding = one("node_unknown_users", node(unknown_users=9, unknown_names=names))
    shown = str(finding.details["Имена"]).split(", ")
    assert len(shown) == 5 and all(len(x) <= 32 for x in shown)


# --- panel_clock_skew ------------------------------------------------------------------------------


def clock(**kw: Any) -> list[ar.Finding]:
    return judge("panel_clock_skew", node(), sync=SyncState(**kw))


def test_panel_clock_skew_verdicts() -> None:
    (met,) = clock(clock_suspended=True, clock_ahead_s=120.0, clock_nodes_used=2)
    assert met.condition_met and met.severity is AlertSeverity.CRITICAL
    assert met.subject_key == "host" and "120,0" in met.title_ru
    (clear,) = clock(clock_suspended=False, clock_ahead_s=29.9)
    assert not clear.condition_met and not clear.undecided
    (band,) = clock(clock_suspended=False, clock_ahead_s=30.0)
    assert band.undecided  # exactly 30 s is still the dead band: "< 30 s" clears
    (mid,) = clock(clock_suspended=False, clock_ahead_s=45.0)
    assert mid.undecided and not mid.condition_met
    (nodata,) = clock(clock_suspended=False, clock_ahead_s=None)
    assert nodata.undecided
    (nan,) = clock(clock_suspended=True, clock_ahead_s=float("nan"))
    assert nan.condition_met  # suspended wins; the NaN is only not shown
    assert met.pending_for_s == 0 and met.clear_checks == 2


def test_panel_clock_skew_needs_sync_facts() -> None:
    assert judge("panel_clock_skew", node()) == []


def test_negative_ahead_means_the_panel_is_behind_and_is_fine() -> None:
    (finding,) = clock(clock_suspended=False, clock_ahead_s=-500.0)
    assert not finding.condition_met and not finding.undecided


# --- shape -----------------------------------------------------------------------------------------


def test_paused_node_findings_are_suppressed() -> None:
    inp = RuleInput(now=NOW, nodes=(node(status="paused", **BAD["node_api_auth"]),))
    run = ar.run_rules(inp, only={"node_api_auth"})
    assert [f.suppress for f in run.findings] == [ar.SuppressReason.PAUSED]


def test_titles_are_russian_and_free_of_secrets() -> None:
    for rule, bad in BAD.items():
        finding = one(rule, node(**bad))
        assert any("а" <= ch.lower() <= "я" for ch in finding.title_ru)
        assert "secret" not in finding.title_ru.lower()


def test_new_nodes_are_not_monitored() -> None:
    for rule in BAD:
        assert judge(rule, node(status="new", **BAD[rule])) == []
