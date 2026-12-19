"""``node_full_poll_failing``: the node answers the fast poll but the full poll keeps failing."""

from __future__ import annotations

import pytest

from mtpanel.domain import alerts_rules as ar
from mtpanel.domain.alerts_rules import DEFAULT_THRESHOLDS, Finding, Thresholds
from tests.unit.test_alerts_support import T0, WARN, node, rule_input

RULE = "node_full_poll_failing"
STALE = DEFAULT_THRESHOLDS.full_poll_stale_after_s


def verdict(finding: Finding) -> str:
    if finding.condition_met:
        return "met"
    return "undecided" if finding.undecided else "clear"


def judge_one(facts: ar.NodeFacts, th: Thresholds = DEFAULT_THRESHOLDS) -> Finding:
    findings = ar.RULES[RULE](rule_input(nodes=(facts,)), th)
    assert len(findings) == 1
    return findings[0]


def test_the_rule_is_registered_and_the_default_is_fifteen_minutes() -> None:
    assert RULE in ar.RULES
    assert ar.RuleName.NODE_FULL_POLL_FAILING.value == RULE
    assert STALE == 15 * 60


@pytest.mark.parametrize(
    ("age", "expected"),
    [
        (0, "clear"),
        (STALE - 1, "clear"),
        (STALE, "clear"),  # strictly "longer than" the threshold
        (STALE + 1, "met"),
        (6 * 3600, "met"),
    ],
)
def test_the_age_of_the_last_successful_full_poll_decides(age: int, expected: str) -> None:
    finding = judge_one(node(1, full_poll_ok_at=T0 - age))
    assert verdict(finding) == expected
    assert finding.severity is WARN
    assert finding.pending_for_s == STALE // 3  # a node resumed after a pause gets a grace


def test_an_unknown_instant_is_not_judged() -> None:
    # the worker substitutes the registration time for a node that never had a full poll
    assert verdict(judge_one(node(1, full_poll_ok_at=None))) == "undecided"


def test_a_node_that_does_not_answer_is_not_judged_here() -> None:
    finding = judge_one(node(1, fast_fail_streak=2, full_poll_ok_at=T0 - 10 * STALE))
    assert verdict(finding) == "undecided"  # node_api_down covers a dead node


def test_the_reason_is_part_of_the_details_and_is_not_invented() -> None:
    finding = judge_one(node(1, full_poll_ok_at=T0 - STALE - 120, full_poll_error="full:http_500"))
    assert finding.details["Причина"] == "full:http_500"
    assert finding.details["Без успешного опроса, мин"] == (STALE + 120) // 60
    bare = judge_one(node(1, full_poll_ok_at=None))
    assert "Причина" not in bare.details
    assert "Без успешного опроса, мин" not in bare.details
    # a clock that stepped back never shows a negative duration
    future = judge_one(node(1, full_poll_ok_at=T0 + 500))
    assert future.details["Без успешного опроса, мин"] == 0


def test_the_finding_is_about_the_node_and_names_it() -> None:
    finding = judge_one(node(7, name="fra-7", full_poll_ok_at=T0 - 3 * STALE))
    assert finding.subject_key == "node:7"
    assert finding.node_id == 7
    assert "fra-7" in finding.title_ru


def test_the_threshold_is_configurable_and_validated() -> None:
    th = Thresholds(full_poll_stale_after_s=60)
    assert verdict(judge_one(node(1, full_poll_ok_at=T0 - 61), th)) == "met"
    assert verdict(judge_one(node(1, full_poll_ok_at=T0 - 60), th)) == "clear"
    with pytest.raises(ValueError, match="full_poll_stale_after_s"):
        Thresholds(full_poll_stale_after_s=0)
    from_settings = Thresholds.from_values({"alerts.full_poll_stale_after_s": 120})
    assert from_settings.full_poll_stale_after_s == 120


def test_a_paused_node_is_suppressed_by_the_runner() -> None:
    inp = rule_input(nodes=(node(1, status="paused", full_poll_ok_at=T0 - 3 * STALE),))
    run = ar.run_rules(inp, only=[RULE])
    assert [f.suppress is not None for f in run.findings] == [True]
