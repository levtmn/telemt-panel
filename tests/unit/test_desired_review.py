"""Review additions for mtpanel.domain.desired: enum inputs and the full status product."""

from __future__ import annotations

import itertools

import pytest

from mtpanel.db.enums import NodeStatus, UserStatus
from mtpanel.domain.desired import (
    NULL_LIMITS,
    SYSTEM_LIMITS,
    Absent,
    Present,
    Snapshot,
    desired,
    desired_hash,
)
from tests.unit.test_desired_support import EXP, NOW, SECRET_A


@pytest.mark.parametrize(
    ("user_status", "node_status"), list(itertools.product(UserStatus, NodeStatus))
)
@pytest.mark.parametrize("expires_at", [None, NOW - 1, NOW, NOW + 1])
@pytest.mark.parametrize("is_system", [False, True])
def test_every_status_pair_of_the_database_enums_is_decided(
    user_status: UserStatus, node_status: NodeStatus, expires_at: int | None, is_system: bool
) -> None:
    """A status added to the enums must be decided here: absent, enabled or disabled."""
    snap = Snapshot(user_status, expires_at, SECRET_A, is_system, node_status)
    got = desired(snap, NOW)
    if user_status is UserStatus.DELETED or node_status is NodeStatus.REMOVED:
        assert got == Absent()
        return
    assert isinstance(got, Present)
    assert user_status in {UserStatus.ACTIVE, UserStatus.DISABLED}
    live = expires_at is None or expires_at > NOW
    assert got.enabled is (user_status is UserStatus.ACTIVE and live)
    assert got.limits == (SYSTEM_LIMITS if is_system else NULL_LIMITS)
    assert got.expiration == expires_at


def test_the_enums_have_exactly_the_statuses_the_design_names() -> None:
    assert {s.value for s in UserStatus} == {"active", "disabled", "deleted"}
    assert {s.value for s in NodeStatus} == {
        "new",
        "provisioning",
        "active",
        "paused",
        "error",
        "removed",
    }


def test_enum_members_and_plain_strings_are_interchangeable() -> None:
    plain = Snapshot("active", EXP, SECRET_A, False, "active")
    typed = Snapshot(UserStatus.ACTIVE, EXP, SECRET_A, False, NodeStatus.ACTIVE)
    assert desired(plain, NOW) == desired(typed, NOW)
    assert desired_hash(desired(plain, NOW)) == desired_hash(desired(typed, NOW))
    assert desired(Snapshot(UserStatus.DELETED, EXP, SECRET_A, False, "active"), NOW) == Absent()
    assert desired(Snapshot("active", EXP, SECRET_A, False, NodeStatus.REMOVED), NOW) == Absent()


def test_desired_does_not_depend_on_anything_but_its_arguments() -> None:
    snap = Snapshot("active", EXP, SECRET_A, False, "active")
    first = desired(snap, NOW)
    for _ in range(3):
        assert desired(snap, NOW) == first
    assert desired(snap, NOW + 10) == first  # still before the expiry: same answer at any "now"
