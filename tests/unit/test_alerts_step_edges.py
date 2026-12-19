"""Edge cases of ``mtpanel.domain.alerts`` found by mutation checks.

These pin corners that the tables of ``test_alerts_step.py`` do not reach: a wait of a single
second, the exact second a mute ends, the shape of the public records and the message kinds.
"""

from __future__ import annotations

import dataclasses
from dataclasses import FrozenInstanceError
from typing import Any, get_args

import pytest

from mtpanel.db.enums import AlertState
from mtpanel.domain import alerts
from mtpanel.domain.alerts import (
    DEFAULT_POLICY,
    AlertEvent,
    EvaluationReport,
    LifecyclePolicy,
    Message,
    NotifyKind,
    SentMessage,
    Step,
    step,
)
from tests.unit.test_alerts_step import PENDING, firing, resolved, silently_resolved
from tests.unit.test_alerts_support import CRIT, T0, met

# ---------------------------------------------------------------------------
# The public records are immutable and slotted
# ---------------------------------------------------------------------------


def _records() -> list[Any]:
    return [
        LifecyclePolicy(),
        firing(),
        Message("fire"),
        Step(None),
        AlertEvent(1, "node_api_down", "node:1", "fired", "critical"),
        SentMessage(1, "node_api_down", "node:1", "fire", None),
        EvaluationReport(),
    ]


@pytest.mark.parametrize("record", _records(), ids=lambda obj: type(obj).__name__)
def test_records_are_frozen_and_slotted(record: Any) -> None:
    first_field = dataclasses.fields(record)[0].name
    with pytest.raises(FrozenInstanceError):
        setattr(record, first_field, getattr(record, first_field))
    assert not hasattr(record, "__dict__")


def test_every_dataclass_of_the_module_is_covered_above() -> None:
    declared = {
        obj
        for obj in vars(alerts).values()
        if isinstance(obj, type)
        and dataclasses.is_dataclass(obj)
        and obj.__module__ == alerts.__name__
    }
    assert declared == {type(obj) for obj in _records()}


def test_message_kinds_are_the_three_of_the_design() -> None:
    assert get_args(NotifyKind) == ("fire", "resolve", "repeat")


# ---------------------------------------------------------------------------
# A wait of one second is a wait
# ---------------------------------------------------------------------------


def test_a_wait_of_one_second_opens_pending_and_fires_one_second_later() -> None:
    opened = step(None, met(pending=1), T0)
    assert opened.state is not None
    assert opened.state.state is PENDING
    assert opened.messages == ()
    assert opened.events == ("opened",)
    waiting = step(opened.state, met(pending=1), T0)
    assert waiting.state is not None
    assert waiting.state.state is PENDING
    fired = step(opened.state, met(pending=1), T0 + 1)
    assert fired.state is not None
    assert fired.state.state is AlertState.FIRING
    assert fired.messages == (Message("fire"),)


def test_a_wait_of_one_second_also_applies_after_a_silent_resolution() -> None:
    row = silently_resolved()
    again = step(row, met(pending=1), row.resolved_at or 0)
    assert again.new_row
    assert again.state is not None
    assert again.state.state is PENDING
    assert again.events == ("opened",)


def test_a_finding_without_a_wait_reopens_the_silently_resolved_row() -> None:
    row = silently_resolved()
    again = step(row, met(pending=0), row.resolved_at or 0)
    assert not again.new_row
    assert again.events == ("reopened",)


def test_a_wait_after_an_announced_resolution_opens_a_pending_row_too() -> None:
    row = resolved()
    again = step(row, met(pending=1), row.resolved_at or 0)
    assert again.new_row
    assert again.state is not None
    assert again.state.state is PENDING
    assert again.state.last_notified_at == row.last_notified_at


# ---------------------------------------------------------------------------
# A mute ends at its end second
# ---------------------------------------------------------------------------


def test_muted_helper_is_true_strictly_before_the_end() -> None:
    state = firing(muted_until=T0 + 100)
    assert alerts._muted(state, T0 + 99) is True
    assert alerts._muted(state, T0 + 100) is False
    assert alerts._muted(state, T0 + 101) is False
    assert alerts._muted(firing(), T0) is False


def test_a_repeat_due_exactly_when_the_mute_ends_goes_out() -> None:
    due = T0 + DEFAULT_POLICY.repeat_interval_s
    state = firing(muted_until=due)
    result = step(state, met(severity=CRIT), due)
    assert result.messages == (Message("repeat", 1),)
    assert result.state is not None
    assert result.state.muted_until is None
    held = step(firing(muted_until=due + 1), met(severity=CRIT), due)
    assert held.messages == ()
    assert held.state is not None
    assert held.state.muted_until == due + 1
