# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""``node_not_writable`` and the drift rule's silence on a node that cannot be written to."""

from __future__ import annotations

from typing import Any

from mtpanel.db.enums import AlertSeverity
from mtpanel.domain import alerts_rules as ar
from mtpanel.domain.alerts_rules import NodeFacts, RuleInput, node_subject

NOW = 1_800_000_000
TITLE = "Узел больше не принимает изменения (откат или API только для чтения)"


def _node(**kw: Any) -> NodeFacts:
    base: dict[str, Any] = {
        "node_id": 1,
        "name": "alpha",
        "status": "active",
        "mode": "observe",
        "full_poll_ok_at": NOW - 60,
        "drift_pairs": 0,
        "not_writable": False,
    }
    base.update(kw)
    return NodeFacts(**base)


def _one(rule: str, node: NodeFacts) -> ar.Finding:
    inp = RuleInput(now=NOW, nodes=(node,))
    (finding,) = [
        f for f in ar.RULES[rule](inp, ar.DEFAULT_THRESHOLDS) if f.subject_key == node_subject(1)
    ]
    return finding


def test_not_writable_is_one_critical_alert_with_the_russian_title() -> None:
    bad = _one("node_not_writable", _node(not_writable=True))
    assert bad.condition_met and not bad.undecided
    assert bad.severity is AlertSeverity.CRITICAL
    assert bad.title_ru.startswith(TITLE)
    assert "alpha" in bad.title_ru


def test_not_writable_clears_when_the_marker_is_gone_and_is_undecided_when_unknown() -> None:
    good = _one("node_not_writable", _node(not_writable=False))
    assert not good.condition_met and not good.undecided
    unknown = _one("node_not_writable", _node(not_writable=None))
    assert unknown.undecided and not unknown.condition_met


def test_no_drift_claim_while_the_node_is_not_writable() -> None:
    finding = _one("node_drift", _node(drift_pairs=2, not_writable=True))
    assert not finding.condition_met
    assert finding.undecided  # an open alert is neither raised nor cleared
    assert "исправ" not in finding.title_ru


def test_drift_title_does_not_claim_a_fix() -> None:
    finding = _one("node_drift", _node(drift_pairs=2))
    assert finding.condition_met
    assert "исправлено" not in finding.title_ru
    assert "2" in finding.title_ru
