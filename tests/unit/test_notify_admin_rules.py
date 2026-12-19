"""Pure rules of the notification center: which action a row allows, masking, validation.

Table-driven over every channel and every status, with exact sets (a wider or narrower rule fails).
"""

from __future__ import annotations

import pytest

from mtpanel.db.enums import NotificationChannel, NotificationStatus
from mtpanel.db.models import Notification
from mtpanel.domain import notify_admin as na
from mtpanel.domain.notify_admin import Action

ADMIN = ("tg_admin", "email_admin")
USER = ("email_user", "tg_user")
STATUSES = tuple(s.value for s in NotificationStatus)
CHANNELS = tuple(c.value for c in NotificationChannel)
PENDING, SENDING, SENT, FAILED, CANCELLED, SUPPRESSED, UNKNOWN = (
    "pending",
    "sending",
    "sent",
    "failed",
    "cancelled",
    "suppressed",
    "unknown",
)


def expected_actions(channel: str, status: str) -> set[Action]:
    """The rule written out independently of the implementation."""
    result: set[Action] = set()
    if status == PENDING:
        result.add(Action.CANCEL)
    if channel in ADMIN and status in (FAILED, UNKNOWN):
        result.add(Action.RETRY)
    if channel in USER and status == UNKNOWN:
        result.add(Action.CHECKED)
    return result


def test_the_enums_have_exactly_the_expected_members() -> None:
    assert set(STATUSES) == {PENDING, SENDING, SENT, FAILED, CANCELLED, SUPPRESSED, UNKNOWN}
    assert set(CHANNELS) == {*ADMIN, *USER}


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("status", STATUSES)
def test_allowed_actions_is_exact_for_every_channel_and_status(channel: str, status: str) -> None:
    assert set(na.allowed_actions(channel, status, None)) == expected_actions(channel, status)


def test_the_full_table_for_the_four_interesting_cells() -> None:
    assert na.allowed_actions("tg_admin", FAILED) == {Action.RETRY}
    assert na.allowed_actions("email_admin", UNKNOWN) == {Action.RETRY}
    assert na.allowed_actions("email_user", UNKNOWN) == {Action.CHECKED}
    assert na.allowed_actions("email_user", FAILED) == frozenset()
    assert na.allowed_actions("tg_user", PENDING) == {Action.CANCEL}


@pytest.mark.parametrize("channel", USER)
@pytest.mark.parametrize("status", STATUSES)
def test_a_user_row_never_offers_retry(channel: str, status: str) -> None:
    assert Action.RETRY not in na.allowed_actions(channel, status, None)


@pytest.mark.parametrize("channel", ADMIN)
@pytest.mark.parametrize("status", STATUSES)
def test_an_admin_row_never_offers_checked(channel: str, status: str) -> None:
    assert Action.CHECKED not in na.allowed_actions(channel, status, None)


@pytest.mark.parametrize("channel", CHANNELS)
@pytest.mark.parametrize("status", [SENT, CANCELLED, SUPPRESSED, SENDING])
def test_closed_and_in_flight_rows_have_no_action(channel: str, status: str) -> None:
    assert na.allowed_actions(channel, status, "anything") == frozenset()


def test_a_marked_unknown_user_row_has_no_action_left() -> None:
    marked = f"{na.MANUAL_MARK}. Было: x"
    assert na.allowed_actions("email_user", UNKNOWN, marked) == frozenset()
    assert na.allowed_actions("email_user", UNKNOWN, "Проверено вручную") == {Action.CHECKED}
    assert na.allowed_actions("email_user", UNKNOWN, None) == {Action.CHECKED}


def test_a_marker_in_the_middle_of_the_error_is_not_a_mark() -> None:
    assert na.is_manually_marked(f"x {na.MANUAL_MARK}") is False
    assert na.is_manually_marked(na.MANUAL_MARK) is True
    assert na.is_manually_marked(None) is False


@pytest.mark.parametrize(
    ("channel", "status", "has_reason"),
    [
        ("email_user", FAILED, True),
        ("tg_user", FAILED, True),
        ("email_user", UNKNOWN, True),
        ("tg_user", UNKNOWN, True),
        ("email_user", SENT, False),
        ("email_user", PENDING, False),
        ("tg_admin", FAILED, False),
        ("email_admin", UNKNOWN, False),
    ],
)
def test_blocked_reason_only_for_failed_and_unknown_user_rows(
    channel: str, status: str, has_reason: bool
) -> None:
    assert (na.blocked_reason(channel, status, None) is not None) is has_reason


def test_blocked_reason_distinguishes_marked_and_unmarked() -> None:
    plain = na.blocked_reason("email_user", UNKNOWN, None)
    marked = na.blocked_reason("email_user", UNKNOWN, na.MANUAL_MARK)
    assert plain is not None
    assert marked is not None
    assert plain != marked
    assert "дубль" in plain
    assert "уже отметили" in marked


@pytest.mark.parametrize(
    ("address", "masked"),
    [
        ("alice@example.com", "a***@e***.com"),
        ("a@b.co", "a***@b***.co"),
        ("bob@mail.example.org", "b***@m***.org"),
        ("x@localhost", "x***@l***"),
        ("nobody", "n***"),
        ("", ""),
        ("  carol@ex.io ", "c***@e***.io"),
        ("dave@", "d***@***"),
    ],
)
def test_mask_email(address: str, masked: str) -> None:
    assert na.mask_email(address) == masked


def test_masked_email_hides_the_local_part_and_the_domain_name() -> None:
    out = na.mask_email("verysecretname@privatecorp.example")
    assert "verysecretname" not in out
    assert "privatecorp" not in out
    assert out.endswith(".example")


def test_mask_recipient_by_channel() -> None:
    assert na.mask_recipient("email_admin", "a@x.com, bob@y.org") == "a***@x***.com, b***@y***.org"
    assert na.mask_recipient("email_user", "alice@example.com") == "a***@e***.com"
    assert na.mask_recipient("tg_admin", "777000111") == "777000111"
    assert na.mask_recipient("tg_user", "-100123") == "-100123"


def test_mask_recipient_redacts_a_secret_in_a_chat_field() -> None:
    leaked = "ee" + "0123456789abcdef" * 2
    assert leaked not in na.mask_recipient("tg_user", leaked)


def test_stored_fingerprint() -> None:
    assert na.stored_fingerprint(None) is None
    assert na.stored_fingerprint(b"") is None
    one = na.stored_fingerprint(b"blob-1")
    two = na.stored_fingerprint(b"blob-2")
    assert one is not None
    assert two is not None
    assert len(one) == 12
    assert one != two
    assert one == na.stored_fingerprint(b"blob-1")


def _row(**fields: object) -> Notification:
    values: dict[str, object] = {
        "created_at": 1000,
        "not_before": 1000,
        "status": SENT,
        "claimed_at": None,
        "sent_at": None,
        "next_attempt_at": None,
    } | fields
    row = Notification()
    for key, value in values.items():
        setattr(row, key, value)
    return row


def test_timeline_is_sorted_and_names_each_event() -> None:
    row = _row(created_at=1000, not_before=1500, claimed_at=1700, sent_at=1710)
    labels = [label for _, label in na.build_timeline(row)]
    assert [at for at, _ in na.build_timeline(row)] == [1000, 1500, 1700, 1710]
    assert labels == [
        "Создано",
        "Должно уйти не раньше",
        "Последняя попытка начата",
        "Доставлено провайдеру",
    ]


def test_timeline_omits_not_before_when_equal_to_created_and_next_attempt_only_when_pending() -> (
    None
):
    plain = _row(next_attempt_at=2000, status=SENT)
    assert [label for _, label in na.build_timeline(plain)] == ["Создано"]
    waiting = _row(next_attempt_at=2000, status=PENDING, claimed_at=1100)
    assert [label for _, label in na.build_timeline(waiting)] == [
        "Создано",
        "Последняя попытка начата",
        "Следующая попытка",
    ]


@pytest.mark.parametrize(
    ("token", "ok"),
    [
        ("123456789:" + "A" * 30, True),
        ("123456789:" + "A" * 29, False),
        ("123456789:" + "A" * 50, True),
        ("123456789:" + "A" * 51, False),
        ("12345:" + "A" * 30, False),
        ("123456789 :" + "A" * 30, False),
        ("not-a-token", False),
    ],
)
def test_bot_token_shape_boundaries(token: str, ok: bool) -> None:
    errors = na.validate_channels_input(bot_token=token, smtp_password="", admin_contact="")
    assert ("bot_token" not in errors) is ok


@pytest.mark.parametrize(
    ("password", "ok"),
    [
        ("x", True),
        ("x" * 256, True),
        ("x" * 257, False),
        (" lead", False),
        ("trail ", False),
        ("in ner", True),
        ("tab\there", False),
    ],
)
def test_smtp_password_boundaries(password: str, ok: bool) -> None:
    errors = na.validate_channels_input(bot_token="", smtp_password=password, admin_contact="")
    assert ("smtp_password" not in errors) is ok


@pytest.mark.parametrize(
    ("contact", "ok"),
    [
        ("", True),
        ("@admin", True),
        ("a" * 200, True),
        ("a" * 201, False),
        ("line one\nline two", True),
        ("bad\x00byte", False),
        ("bell\x07", False),
    ],
)
def test_admin_contact_boundaries(contact: str, ok: bool) -> None:
    errors = na.validate_channels_input(bot_token="", smtp_password="", admin_contact=contact)
    assert ("admin_contact" not in errors) is ok


def test_validation_messages_never_echo_the_value() -> None:
    bad_token = "123:" + "Z" * 5 + "-LEAK"
    bad_password = " leaked-password "
    errors = na.validate_channels_input(
        bot_token=bad_token, smtp_password=bad_password, admin_contact=""
    )
    assert set(errors) == {"bot_token", "smtp_password"}
    joined = " ".join(errors.values())
    assert "LEAK" not in joined
    assert "leaked-password" not in joined


def test_empty_secrets_mean_keep_and_are_valid() -> None:
    assert na.validate_channels_input(bot_token="", smtp_password="", admin_contact="") == {}


def test_constants_have_the_documented_values() -> None:
    assert na.TEST_RATE_LIMIT_S == 30
    assert na.PAGE_SIZE == 50
    assert na.STATUS_WINDOW_S == 86400
    assert na.ADMIN_CONTACT_MAX_CHARS == 200
    assert dict(na.TEST_KINDS) == {"telegram": "tg_admin", "email": "email_admin"}
