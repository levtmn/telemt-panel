"""parse_expiry and plan_sweep: the pure core of `expire-sweep` (design 7.4)."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.integration.node_helper.support import load_helper

helper = load_helper()
NOW = 1_800_000_000  # 2027-01-15T08:00:00Z


def epoch(text: str) -> int:
    return int(datetime.fromisoformat(text).timestamp())


# --- parse_expiry -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01Z", 1),
        ("2026-12-31T20:59:00Z", epoch("2026-12-31T20:59:00+00:00")),
        ("2026-12-31T20:59:00+00:00", epoch("2026-12-31T20:59:00+00:00")),
        ("2026-12-31T23:59:00+03:00", epoch("2026-12-31T20:59:00+00:00")),
        ("2026-12-31T20:59:00-05:30", epoch("2027-01-01T02:29:00+00:00")),
        ("2026-12-31t20:59:00z", epoch("2026-12-31T20:59:00+00:00")),
        ("2026-12-31 20:59:00Z", epoch("2026-12-31T20:59:00+00:00")),
        ("2024-02-29T00:00:00Z", epoch("2024-02-29T00:00:00+00:00")),
        ("2000-02-29T00:00:00Z", epoch("2000-02-29T00:00:00+00:00")),
        ("9999-12-31T23:59:59Z", epoch("9999-12-31T23:59:59+00:00")),
        ("0001-01-01T00:00:00Z", epoch("0001-01-01T00:00:00+00:00")),
        # fractions round UP: the cut is never early
        ("2026-12-31T20:59:00.000Z", epoch("2026-12-31T20:59:00+00:00")),
        ("2026-12-31T20:59:00.000000000Z", epoch("2026-12-31T20:59:00+00:00")),
        ("2026-12-31T20:59:00.001Z", epoch("2026-12-31T20:59:01+00:00")),
        ("2026-12-31T20:59:00.999999999+00:00", epoch("2026-12-31T20:59:01+00:00")),
        # leap second is the first second of the next minute
        ("2016-12-31T23:59:60Z", epoch("2017-01-01T00:00:00+00:00")),
    ],
)
def test_parse_expiry_accepts(text: str, expected: int) -> None:
    assert helper.parse_expiry(text) == expected


def test_year_zero_is_in_the_past_and_ordered() -> None:
    year0 = helper.parse_expiry("0000-01-01T00:00:00Z")
    assert year0 is not None
    assert year0 < helper.parse_expiry("0001-01-01T00:00:00Z") < 0
    assert helper.parse_expiry("0000-02-29T00:00:00Z") is not None  # year 0 is a leap year
    assert (
        helper.parse_expiry("0000-02-29T00:00:00Z") - helper.parse_expiry("0000-02-28T00:00:00Z")
        == 86400
    )


@pytest.mark.parametrize(
    "value",
    [
        "", " ", "garbage", "2026-12-31", "2026-12-31T20:59:00", "2026-12-31T20:59Z",
        "2026-12-31T20:59:00ZZ", "2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z",
        "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-04-31T00:00:00Z",
        "2026-12-32T00:00:00Z", "2026-12-00T00:00:00Z", "2026-12-31T24:00:00Z",
        "2026-12-31T20:60:00Z", "2026-12-31T20:59:61Z", "2026-12-31T20:59:00+24:00",
        "2026-12-31T20:59:00+00:60", "2026-12-31T20:59:00+0000", "2026-12-31T20:59:00 Z",
        " 2026-12-31T20:59:00Z", "2026-12-31T20:59:00Z ", "2026-12-31T20:59:00Z\n",
        "2026-12-31T20:59:00.Z", "2026-12-31T20:59:00.1234567890Z", "+2026-12-31T20:59:00Z",
        "2026-12-31T20:59:00๑Z", "２026-12-31T20:59:00Z", "20261231T205900Z",
        "2026-12-31T20:59:00Z" + "0" * 40, "-001-12-31T20:59:00Z", "10000-01-01T00:00:00Z",
    ],
)  # fmt: skip
def test_parse_expiry_rejects_garbage(value: str) -> None:
    assert helper.parse_expiry(value) is None


@pytest.mark.parametrize("value", [None, 5, 5.5, True, [], {}, b"2026-12-31T20:59:00Z", object()])
def test_parse_expiry_rejects_non_strings(value: object) -> None:
    assert helper.parse_expiry(value) is None


def test_parse_expiry_handles_toml_datetime_objects() -> None:
    aware = datetime(2026, 12, 31, 20, 59, tzinfo=UTC)
    assert helper.parse_expiry(aware) == int(aware.timestamp())
    msk = datetime(2026, 12, 31, 23, 59, tzinfo=timezone(timedelta(hours=3)))
    assert helper.parse_expiry(msk) == int(aware.timestamp())
    assert helper.parse_expiry(aware.replace(microsecond=1)) == int(aware.timestamp()) + 1
    assert helper.parse_expiry(datetime(2026, 12, 31, 20, 59)) is None  # naive: ambiguous


@settings(derandomize=True, max_examples=400, deadline=None)
@given(
    moment=st.datetimes(min_value=datetime(1, 1, 2), max_value=datetime(9999, 12, 30)),
    offset_minutes=st.integers(min_value=-23 * 60 - 59, max_value=23 * 60 + 59),
    zulu=st.booleans(),
)
def test_parse_expiry_matches_datetime_for_every_representable_instant(
    moment: datetime, offset_minutes: int, zulu: bool
) -> None:
    moment = moment.replace(microsecond=0)
    tz = timezone(timedelta(minutes=offset_minutes))
    aware = moment.replace(tzinfo=tz)
    if zulu:
        aware = moment.replace(tzinfo=UTC)
    sign = "+" if offset_minutes >= 0 else "-"
    hh, mm = divmod(abs(offset_minutes), 60)
    suffix = "Z" if zulu else f"{sign}{hh:02d}:{mm:02d}"
    text = f"{moment.year:04d}" + moment.strftime("-%m-%dT%H:%M:%S") + suffix
    assert helper.parse_expiry(text) == int(
        (aware - datetime(1970, 1, 1, tzinfo=UTC)).total_seconds()
    )


@settings(derandomize=True, max_examples=300, deadline=None)
@given(text=st.text(max_size=60))
def test_parse_expiry_never_raises(text: str) -> None:
    result = helper.parse_expiry(text)
    assert result is None or isinstance(result, int)


# --- plan_sweep ---------------------------------------------------------------------------


def access(
    expirations: dict[str, Any],
    *,
    enabled: dict[str, Any] | None = None,
    users: Any = "all",
) -> dict[str, Any]:
    table: dict[str, Any] = {"user_expirations": expirations}
    if enabled is not None:
        table["user_enabled"] = enabled
    table["users"] = dict.fromkeys(expirations, "x") if users == "all" else users
    return {"access": table}


def iso(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_expiry_exactly_now_is_due_and_one_second_later_is_not() -> None:
    plan = helper.plan_sweep(access({"a": iso(NOW), "b": iso(NOW + 1), "c": iso(NOW - 1)}), NOW)
    assert plan.due == ["c", "a"]  # most overdue first
    assert plan.checked == 3
    assert plan.invalid == 0


def test_far_future_none_and_missing_expiry_are_untouched() -> None:
    plan = helper.plan_sweep(access({"a": "9999-12-31T23:59:59Z", "b": iso(NOW + 86400)}), NOW)
    assert plan.due == []
    assert plan.checked == 2


def test_users_without_an_expiry_entry_are_never_listed() -> None:
    data = access({"a": iso(NOW - 5)})
    data["access"]["users"]["noexp"] = "x"
    assert helper.plan_sweep(data, NOW).due == ["a"]


def test_already_disabled_users_are_skipped_and_not_counted() -> None:
    plan = helper.plan_sweep(
        access({"a": iso(NOW - 5), "b": iso(NOW - 5)}, enabled={"a": False}), NOW
    )
    assert plan.due == ["b"]
    assert plan.checked == 1


@pytest.mark.parametrize("flag", [True, "false", 0, None, [], {}, "no"])
def test_only_a_literal_false_counts_as_disabled(flag: object) -> None:
    plan = helper.plan_sweep(access({"a": iso(NOW - 5)}, enabled={"a": flag}), NOW)
    assert plan.due == ["a"]


def test_probe_is_never_touched_or_counted() -> None:
    plan = helper.plan_sweep(access({"_probe": iso(NOW - 5), "a": iso(NOW - 5)}), NOW)
    assert plan.due == ["a"]
    assert plan.checked == 1


def test_probe_with_garbage_expiry_is_ignored_silently() -> None:
    plan = helper.plan_sweep(access({"_probe": "garbage"}), NOW)
    assert (plan.checked, plan.invalid, plan.due) == (0, 0, [])


def test_users_missing_from_the_users_table_are_skipped() -> None:
    plan = helper.plan_sweep(
        access({"a": iso(NOW - 5), "ghost": iso(NOW - 5)}, users={"a": "x"}), NOW
    )
    assert plan.due == ["a"]


@pytest.mark.parametrize("users", [None, "x", 5, []])
def test_a_missing_or_garbage_users_table_does_not_filter(users: Any) -> None:
    data = access({"a": iso(NOW - 5)})
    if users is None:
        del data["access"]["users"]
    else:
        data["access"]["users"] = users
    assert helper.plan_sweep(data, NOW).due == ["a"]


@pytest.mark.parametrize(
    "name",
    ["", ".", "..", "a/b", "a b", "a\n", "a" * 65, "a;b", "ü", "a%2fb", "a\x00b", "../x"],
)
def test_invalid_user_names_are_errors_and_never_due(name: str) -> None:
    plan = helper.plan_sweep(access({name: iso(NOW - 5)}, users={name: "x"}), NOW)
    assert plan.due == []
    assert plan.invalid == 1
    assert plan.checked == 1


@pytest.mark.parametrize("name", ["a", "A-b_c.d", "0", "a" * 64, "-x", ".x", "x.", "_x"])
def test_valid_user_names_are_due(name: str) -> None:
    plan = helper.plan_sweep(access({name: iso(NOW - 5)}), NOW)
    assert plan.due == [name]


def test_garbage_expiry_values_are_counted_per_user_without_hiding_the_rest() -> None:
    plan = helper.plan_sweep(
        access({"a": "garbage", "b": iso(NOW - 5), "c": 17, "d": None_or_list()}), NOW
    )
    assert plan.due == ["b"]
    assert plan.invalid == 3
    assert plan.checked == 4


def None_or_list() -> list[int]:
    return [1]


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"access": None},
        {"access": []},
        {"access": {}},
        {"access": {"user_expirations": None}},
        {"access": {"user_expirations": []}},
        {"access": {"user_expirations": "x"}},
        {"other": {}},
    ],
)
def test_malformed_documents_plan_nothing(data: dict[str, Any]) -> None:
    plan = helper.plan_sweep(data, NOW)
    assert (plan.checked, plan.due, plan.invalid, plan.over_limit) == (0, [], 0, 0)


def test_garbage_user_enabled_table_is_ignored() -> None:
    data = access({"a": iso(NOW - 5)})
    data["access"]["user_enabled"] = "nope"
    assert helper.plan_sweep(data, NOW).due == ["a"]


def test_cap_keeps_the_most_overdue_users_and_counts_the_rest() -> None:
    exps = {f"u{i:04d}": iso(NOW - 10_000 + i) for i in range(30)}
    plan = helper.plan_sweep(access(exps), NOW, max_users=10)
    assert plan.due == [f"u{i:04d}" for i in range(10)]
    assert plan.checked == 10
    assert plan.over_limit == 20


def test_cap_boundary_exactly_at_the_limit() -> None:
    exps = {f"u{i}": iso(NOW - 5) for i in range(10)}
    plan = helper.plan_sweep(access(exps), NOW, max_users=10)
    assert (plan.checked, plan.over_limit, len(plan.due)) == (10, 0, 10)
    plan = helper.plan_sweep(access({**exps, "extra": iso(NOW - 5)}), NOW, max_users=10)
    assert (plan.checked, plan.over_limit, len(plan.due)) == (10, 1, 10)


def test_default_cap_is_2000() -> None:
    assert helper.SWEEP_MAX_USERS == 2000
    exps = {f"u{i}": iso(NOW - 5) for i in range(2001)}
    plan = helper.plan_sweep(access(exps), NOW)
    assert (len(plan.due), plan.over_limit) == (2000, 1)


def test_disabled_users_do_not_use_up_the_cap() -> None:
    exps = {f"old{i}": iso(NOW - 100_000 + i) for i in range(20)}
    exps["fresh"] = iso(NOW - 1)
    plan = helper.plan_sweep(
        access(exps, enabled={n: False for n in exps if n != "fresh"}), NOW, max_users=5
    )
    assert plan.due == ["fresh"]


def test_garbage_expiries_sort_last_and_never_displace_real_ones() -> None:
    exps: dict[str, Any] = {f"bad{i}": "garbage" for i in range(5)}
    exps["real"] = iso(NOW - 1)
    plan = helper.plan_sweep(access(exps), NOW, max_users=3)
    assert plan.due == ["real"]


@settings(derandomize=True, max_examples=200, deadline=None)
@given(
    entries=st.dictionaries(
        st.text(alphabet="abcdefghij_-.", min_size=1, max_size=6),
        st.integers(min_value=-2000, max_value=2000),
        max_size=25,
    )
)
def test_due_is_exactly_the_set_of_passed_expiries(entries: dict[str, int]) -> None:
    exps = {n: iso(NOW + delta) for n, delta in entries.items() if n != "_probe"}
    plan = helper.plan_sweep(access(exps), NOW)
    expected = {n for n, delta in entries.items() if delta <= 0 and n not in ("_probe", ".", "..")}
    assert set(plan.due) == expected
    assert plan.due == sorted(plan.due, key=lambda n: (entries[n], n))
