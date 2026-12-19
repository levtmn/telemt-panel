"""``parse_amount`` / ``format_amount``: the strict money input of the billing forms."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain import billing
from mtpanel.domain.errors import ValidationError

NBSP = " "
NNBSP = " "


@pytest.mark.parametrize(
    ("text", "minor"),
    [
        ("0", 0),
        ("0,00", 0),
        ("0.0", 0),
        ("300", 30000),
        ("300,50", 30050),
        ("300.5", 30050),
        ("300.05", 30005),
        ("300,5", 30050),
        ("  300  ", 30000),
        ("1 500", 150000),
        (f"1{NBSP}500,25", 150025),
        (f"1{NNBSP}234{NBSP}567", 123456700),
        ("300\n", 30000),
        ("007", 700),
        ("10000000", billing.MAX_AMOUNT_MINOR),
        ("10000000,00", billing.MAX_AMOUNT_MINOR),
        ("9999999,99", billing.MAX_AMOUNT_MINOR - 1),
    ],
)
def test_accepted_inputs(text: str, minor: int) -> None:
    assert billing.parse_amount(text) == minor


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "abc",
        "3 00",  # a group of two digits
        "1 5000",  # a group of four digits
        "1  500",  # two spaces
        "300,",
        ",50",
        "300,505",  # three decimals
        "300.50.1",
        "300,50,1",
        "1e3",
        "0x10",
        "+300",
        "300 ₽",
        "٣٠٠",  # Arabic-Indic digits are not ASCII digits
        "30\n0",
        "1,500.00",
        "NaN",
        "inf",
    ],
)
def test_rejected_inputs(text: str) -> None:
    with pytest.raises(ValidationError) as caught:
        billing.parse_amount(text)
    assert caught.value.field == "amount_minor"


def test_negative_has_its_own_message() -> None:
    with pytest.raises(ValidationError, match="отрицательной"):
        billing.parse_amount("-1")
    with pytest.raises(ValidationError, match="отрицательной"):
        billing.parse_amount("-0,01")


@pytest.mark.parametrize("text", ["10000000,01", "10000001", "99999999999999999999999"])
def test_upper_bound_is_exclusive_above_the_maximum(text: str) -> None:
    with pytest.raises(ValidationError, match="слишком большая"):
        billing.parse_amount(text)


@pytest.mark.parametrize("value", [None, 300, 3.5, b"300", ["300"]])
def test_non_text_is_refused(value: object) -> None:
    with pytest.raises(ValidationError):
        billing.parse_amount(value)


def test_the_field_name_is_configurable() -> None:
    with pytest.raises(ValidationError) as caught:
        billing.parse_amount("x", field="amount")
    assert caught.value.field == "amount"


@pytest.mark.parametrize(
    ("minor", "text"),
    [(0, "0"), (5, "0,05"), (50, "0,50"), (100, "1"), (30000, "300"), (30050, "300,50")],
)
def test_format(minor: int, text: str) -> None:
    assert billing.format_amount(minor) == text


@pytest.mark.parametrize("bad", [-1, True, 1.5, "1", None])
def test_format_refuses_non_amounts(bad: object) -> None:
    with pytest.raises(ValueError, match="non-negative"):
        billing.format_amount(bad)  # type: ignore[arg-type]


@settings(derandomize=True, max_examples=300)
@given(st.integers(min_value=0, max_value=billing.MAX_AMOUNT_MINOR))
def test_format_then_parse_is_the_identity(minor: int) -> None:
    assert billing.parse_amount(billing.format_amount(minor)) == minor


@settings(derandomize=True, max_examples=300)
@given(st.integers(min_value=0, max_value=billing.MAX_AMOUNT_MINOR))
def test_dot_and_comma_are_equivalent(minor: int) -> None:
    text = billing.format_amount(minor)
    assert billing.parse_amount(text.replace(",", ".")) == billing.parse_amount(text)


@settings(derandomize=True, max_examples=300)
@given(st.text(max_size=24))
def test_arbitrary_text_never_escapes_as_anything_but_validation_error(text: str) -> None:
    try:
        value = billing.parse_amount(text)
    except ValidationError:
        return
    assert 0 <= value <= billing.MAX_AMOUNT_MINOR


@settings(derandomize=True, max_examples=200)
@given(st.integers(min_value=0, max_value=billing.MAX_AMOUNT_MINOR // 100))
def test_thousands_groups_do_not_change_the_value(major: int) -> None:
    grouped = f"{major:,}".replace(",", " ")
    assert billing.parse_amount(grouped) == major * 100
