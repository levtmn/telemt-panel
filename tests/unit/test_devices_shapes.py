"""Shape of the value objects of the algos package: immutable and slotted (a cheap, fast file).

The tick results travel between the tracker, the writer, the alert code and the UI; nobody may
edit them in place, and the per-instance ``__dict__`` would only waste memory at 1000 users.
"""

from __future__ import annotations

import dataclasses

import pytest

from mtpanel.domain import devices, ipnorm, tick_writer, traffic


def _value_objects() -> list[type]:
    return [
        devices.DeviceSettings,
        devices.UserTick,
        devices.NodeTick,
        devices.TickResult,
        devices.OverageState,
        devices.OverageOpened,
        devices.OverageEscalated,
        devices.OverageClosed,
        devices.OverageOutcome,
        devices.OverageStep,
        ipnorm.ClassifiedIps,
        traffic.TrafficCursor,
        tick_writer.OverageRecord,
        tick_writer.TickWriteResult,
        tick_writer.TrafficWriteResult,
    ]


@pytest.mark.parametrize("cls", _value_objects(), ids=lambda cls: cls.__name__)
def test_value_objects_are_frozen_and_slotted(cls: type) -> None:
    """A tick result is shared between the writer, the alert code and the UI: nobody may edit it."""
    params = cls.__dataclass_params__  # type: ignore[attr-defined]
    assert params.frozen, cls.__name__
    assert "__slots__" in vars(cls), cls.__name__  # slots=True: no per-instance __dict__
    assert dataclasses.is_dataclass(cls)
