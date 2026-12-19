"""``domain.errors``: the error types and the shared normalisers."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Plan
from mtpanel.domain import (
    Conflict,
    DomainError,
    Forbidden,
    NotFound,
    ValidationError,
)
from mtpanel.domain.errors import (
    add_or_conflict,
    check_bool,
    check_int,
    clean_text,
    now_ts,
    unique_guard,
)
from mtpanel.timeutil import FakeClock

# --- the error types ------------------------------------------------------------------------


@pytest.mark.parametrize("cls", [NotFound, Conflict, ValidationError, Forbidden])
def test_every_error_is_a_domain_error_with_a_message_and_field(cls: type[DomainError]) -> None:
    exc = cls("Что-то не так", "username")
    assert isinstance(exc, DomainError)
    assert isinstance(exc, Exception)
    assert exc.message == "Что-то не так"
    assert str(exc) == "Что-то не так"
    assert exc.field == "username"
    assert "Что-то не так" in repr(exc)
    assert cls("m").field is None


def test_field_may_be_given_by_keyword() -> None:
    assert ValidationError("m", field="x").field == "x"


# --- clean_text -----------------------------------------------------------------------------


def test_clean_text_strips_and_normalises_to_nfc() -> None:
    decomposed = "Й"  # 'И' + combining breve
    assert clean_text(f"  {decomposed}ван ", field="f", label="L", max_len=20) == "Йван"


@pytest.mark.parametrize("blank", [None, "", "   ", "\t "])
def test_clean_text_blank_is_none_unless_required(blank: str | None) -> None:
    assert clean_text(blank, field="f", label="L", max_len=5) is None
    with pytest.raises(ValidationError, match="обязательно") as err:
        clean_text(blank, field="f", label="L", max_len=5, required=True)
    assert err.value.field == "f"


def test_clean_text_length_counts_characters_not_bytes() -> None:
    assert clean_text("я" * 5, field="f", label="L", max_len=5) == "я" * 5
    with pytest.raises(ValidationError, match="слишком длинное"):
        clean_text("я" * 6, field="f", label="L", max_len=5)


@pytest.mark.parametrize("bad", ["a\x00b", "a\x07b", "a\x1bb", "a\nb", "a\tb", "a‮b"])
def test_clean_text_rejects_control_and_bidi_characters(bad: str) -> None:
    with pytest.raises(ValidationError, match="недопустимые"):
        clean_text(bad, field="f", label="L", max_len=20)


def test_clean_text_multiline_allows_newlines_but_not_other_controls() -> None:
    assert clean_text("a\nb\tc", field="f", label="L", max_len=20, multiline=True) == "a\nb\tc"
    with pytest.raises(ValidationError):
        clean_text("a\x00b", field="f", label="L", max_len=20, multiline=True)
    with pytest.raises(ValidationError):
        clean_text("a‮b", field="f", label="L", max_len=20, multiline=True)


def test_clean_text_keeps_emoji_joiners() -> None:
    family = "👨‍👩‍👧"
    assert clean_text(family, field="f", label="L", max_len=20) == family


@pytest.mark.parametrize("not_text", [5, b"x", ["x"], True])
def test_clean_text_rejects_non_strings(not_text: object) -> None:
    with pytest.raises(ValidationError, match="строкой"):
        clean_text(not_text, field="f", label="L", max_len=5)


# --- check_int / check_bool -----------------------------------------------------------------


def test_check_int_bounds_are_inclusive() -> None:
    assert check_int(1, field="f", label="L", min_value=1, max_value=3) == 1
    assert check_int(3, field="f", label="L", min_value=1, max_value=3) == 3
    for bad in (0, 4, -1):
        with pytest.raises(ValidationError, match="от 1 до 3"):
            check_int(bad, field="f", label="L", min_value=1, max_value=3)


@pytest.mark.parametrize("bad", [True, False, "3", 3.0, None])
def test_check_int_rejects_bool_and_non_int(bad: object) -> None:
    with pytest.raises(ValidationError, match="целым"):
        check_int(bad, field="f", label="L", min_value=0, max_value=5)


def test_check_bool_accepts_only_real_bools() -> None:
    assert check_bool(True, field="f", label="L") is True
    assert check_bool(False, field="f", label="L") is False
    for bad in (1, 0, "true", None):
        with pytest.raises(ValidationError):
            check_bool(bad, field="f", label="L")


# --- now_ts ---------------------------------------------------------------------------------


def test_now_ts_uses_the_injected_clock_or_the_wall_clock() -> None:
    assert now_ts(FakeClock(1_700_000_000)) == 1_700_000_000
    assert now_ts(None) > 1_700_000_000


# --- the persistence helpers ----------------------------------------------------------------


def _plan(code: str, name: str) -> Plan:
    return Plan(code=code, name=name, kind="free", created_at=1, updated_at=1)


async def test_add_or_conflict_inserts(session: AsyncSession) -> None:
    plan = await add_or_conflict(session, _plan("a", "A"), message="dup")
    assert plan.id is not None


async def test_add_or_conflict_maps_unique_violation_and_keeps_the_session_usable(
    session: AsyncSession,
) -> None:
    await add_or_conflict(session, _plan("a", "A"), message="dup")
    with pytest.raises(Conflict, match="dup") as err:
        await add_or_conflict(session, _plan("a", "B"), message="dup", field="code")
    assert err.value.field == "code"
    # the failed row is gone and the outer transaction still works
    assert (await session.execute(select(Plan.code))).scalars().all() == ["a"]
    await add_or_conflict(session, _plan("b", "B"), message="dup")
    assert sorted((await session.execute(select(Plan.code))).scalars().all()) == ["a", "b"]


async def test_other_integrity_errors_are_not_disguised_as_conflicts(
    session: AsyncSession,
) -> None:
    from sqlalchemy.exc import IntegrityError

    bad = Plan(code="x", name="X", kind="nonsense", created_at=1, updated_at=1)  # CHECK fails
    with pytest.raises(IntegrityError):
        await add_or_conflict(session, bad, message="dup")


async def test_unique_guard_maps_a_violation_caused_by_an_update(session: AsyncSession) -> None:
    plan = await add_or_conflict(session, _plan("a", "A"), message="dup")
    await add_or_conflict(session, _plan("b", "B"), message="dup")
    with pytest.raises(Conflict, match="taken") as err:
        async with unique_guard(session, message="taken", field="code"):
            plan.code = "b"  # the change is made inside the guard, so it is rolled back with it
    assert err.value.field == "code"
    # the outer transaction is intact and the failed change is gone
    assert sorted((await session.execute(select(Plan.code))).scalars().all()) == ["a", "b"]
    await add_or_conflict(session, _plan("c", "C"), message="dup")


async def test_unique_guard_lets_other_exceptions_through(session: AsyncSession) -> None:
    with pytest.raises(RuntimeError, match="boom"):
        async with unique_guard(session, message="taken"):
            raise RuntimeError("boom")
    await add_or_conflict(session, _plan("a", "A"), message="dup")  # the session is fine
