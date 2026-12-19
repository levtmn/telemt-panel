"""``[smtp] reply_to`` and ``from_name``: config validation and the headers of a built message."""

from __future__ import annotations

import email
from email import policy
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from mtpanel.channels import ChannelError
from mtpanel.channels.email import send
from mtpanel.config import Smtp

# --- config matrix -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "reply_to", "from_name"),
    [
        ({}, None, None),
        ({"reply_to": "support@example.com"}, "support@example.com", None),
        ({"from_name": "Телега"}, None, "Телега"),
        ({"from_name": "x" * 64}, None, "x" * 64),
        (
            {"from_name": "Панель", "reply_to": "a.b+c@mail.example.org"},
            "a.b+c@mail.example.org",
            "Панель",
        ),
    ],
)
def test_smtp_config_accepts(
    values: dict[str, Any], reply_to: str | None, from_name: str | None
) -> None:
    smtp = Smtp.model_validate(values)
    assert smtp.reply_to == reply_to
    assert smtp.from_name == from_name


@pytest.mark.parametrize(
    "values",
    [
        {"reply_to": "a@example.com, b@example.com"},  # several addresses
        {"reply_to": "a@example.com b@example.com"},
        {"reply_to": "Support <support@example.com>"},  # a name in the address field
        {"reply_to": "support"},
        {"reply_to": ""},
        {"reply_to": "a@example.com\r\nBcc: x@example.com"},
        {"reply_to": "a@example.com\n"},
        {"reply_to": "a..b@example.com"},
        {"from_name": ""},
        {"from_name": "x" * 65},
        {"from_name": " padded "},
        {"from_name": "Evil\r\nBcc: x@example.com"},
        {"from_name": "Evil\nname"},
        {"from_name": "tab\tname"},
        {"from_name": "line sep"},
        {"from_name": "nul\x00"},
    ],
)
def test_smtp_config_rejects(values: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Smtp.model_validate(values)


# --- built messages ----------------------------------------------------------------------------


class Spy:
    def __init__(self) -> None:
        self.message: Any = None

    async def __call__(self, message: Any, /, **kwargs: Any) -> None:
        self.message = message
        self.kwargs = kwargs


def smtp(**over: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "host": "smtp.example.com",
        "port": 587,
        "starttls": True,
        "user": None,
        "from_addr": "panel@example.com",
    }
    values.update(over)
    return SimpleNamespace(**values)


async def built(**over: Any) -> tuple[Any, Spy]:
    spy = Spy()
    await send(smtp(**over), None, "u@example.com", "Тема", "Тело", smtp_send=spy)
    parsed = email.message_from_bytes(spy.message.as_bytes(), policy=policy.default)
    return parsed, spy


async def test_neither_setting_means_neither_header() -> None:
    parsed, spy = await built()
    assert parsed["Reply-To"] is None
    assert parsed["From"] == "panel@example.com"
    assert spy.kwargs["sender"] == "panel@example.com"


async def test_reply_to_only() -> None:
    parsed, spy = await built(reply_to="support@example.com")
    assert parsed["Reply-To"] == "support@example.com"
    assert parsed["From"] == "panel@example.com"
    assert spy.kwargs["sender"] == "panel@example.com"


async def test_from_name_only_ascii() -> None:
    parsed, _ = await built(from_name="Panel")
    assert parsed["Reply-To"] is None
    assert parsed["From"].addresses[0].display_name == "Panel"
    assert parsed["From"].addresses[0].addr_spec == "panel@example.com"
    raw = parsed.as_bytes().split(b"\r\n\r\n", 1)[0]
    assert b"From: Panel <panel@example.com>" in raw


async def test_both_settings_and_cyrillic_name_is_rfc2047() -> None:
    parsed, spy = await built(from_name="Телега", reply_to="support@example.com")
    assert parsed["Reply-To"] == "support@example.com"
    address = parsed["From"].addresses[0]
    assert address.display_name == "Телега"
    assert address.addr_spec == "panel@example.com"
    wire = spy.message.as_bytes().split(b"\r\n\r\n", 1)[0]
    assert all(b < 128 for b in wire)
    assert b"From: =?utf-8?" in wire
    assert spy.kwargs["sender"] == "panel@example.com"  # the envelope sender is unchanged


async def test_the_name_in_a_configured_from_addr_is_replaced_by_from_name() -> None:
    parsed, _ = await built(from_addr="Old Name <panel@example.com>", from_name="Новое")
    assert parsed["From"].addresses[0].display_name == "Новое"
    assert parsed["From"].addresses[0].addr_spec == "panel@example.com"


@pytest.mark.parametrize(
    "over",
    [
        {"from_name": "Evil\r\nBcc: x@example.com"},
        {"from_name": "Evil\nname"},
        {"from_name": "a b"},
        {"reply_to": "a@example.com\r\nBcc: x@example.com"},
        {"reply_to": "a@example.com\n"},
        {"reply_to": "a@example.com, b@example.com"},
        {"reply_to": "Name <a@example.com>"},
    ],
)
async def test_crlf_and_non_plain_values_are_refused_before_sending(over: dict[str, Any]) -> None:
    spy = Spy()
    with pytest.raises(ChannelError) as info:
        await send(smtp(**over), None, "u@example.com", "S", "B", smtp_send=spy)
    assert spy.message is None
    assert info.value.kind == "permanent"
