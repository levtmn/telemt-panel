"""The sender loop: persistent channels, fingerprint rebuilds, one sender, a busy database."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import Channel, ChannelError, scrub_text
from mtpanel.config import Smtp
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Notification, Setting
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.timeutil import FakeClock
from mtpanel.worker import notify
from mtpanel.worker.notify import (
    BOT_TOKEN_KEY,
    SMTP_PASSWORD_KEY,
    ChannelConfig,
    SenderLoop,
    config_fingerprint,
    default_channels_factory,
    secret_context,
)
from tests.unit.test_worker_runtime_support import (
    FAKE_SMTP_PASSWORD,
    FAKE_TOKEN,
    T0,
    RecordingChannel,
    admin_recipients,
    make_clock,
    notifications,
)

KEY = bytes(range(32))
SMTP = Smtp(
    host="smtp.example.com", port=587, from_addr="panel@example.com", admin_to=["a@example.com"]
)

# ---------------------------------------------------------------------------------------------
# Pure pieces
# ---------------------------------------------------------------------------------------------


def test_secret_context_names_the_setting() -> None:
    assert secret_context("telegram.bot_token") == "settings:telegram.bot_token"
    assert secret_context("a") != secret_context("b")


def test_fingerprint_is_stable_and_sensitive_to_every_input() -> None:
    base = config_fingerprint(b"tok", b"pw", SMTP)
    assert config_fingerprint(b"tok", b"pw", SMTP) == base
    assert config_fingerprint(b"tok2", b"pw", SMTP) != base
    assert config_fingerprint(b"tok", b"pw2", SMTP) != base
    assert config_fingerprint(None, b"pw", SMTP) != base
    assert config_fingerprint(b"tok", None, SMTP) != base
    assert config_fingerprint(b"tok", b"pw", None) != base
    assert config_fingerprint(b"tok", b"pw", SMTP.model_copy(update={"host": "other"})) != base
    assert config_fingerprint(b"tok", b"pw", SMTP.model_copy(update={"port": 465})) != base
    assert (
        config_fingerprint(b"tok", b"pw", SMTP.model_copy(update={"admin_to": ["b@x.org"]})) != base
    )


def test_fingerprint_distinguishes_missing_from_empty_and_swapped_blobs() -> None:
    assert config_fingerprint(None, None, None) != config_fingerprint(b"", None, None)
    assert config_fingerprint(b"a", b"b", None) != config_fingerprint(b"b", b"a", None)


def test_fingerprint_does_not_contain_the_ciphertext() -> None:
    blob = b"v1-very-recognisable-ciphertext"
    assert blob.decode() not in config_fingerprint(blob, blob, SMTP)


def test_channel_config_repr_hides_secrets() -> None:
    config = ChannelConfig(bot_token=FAKE_TOKEN, smtp=SMTP, smtp_password=FAKE_SMTP_PASSWORD)
    text = repr(config)
    assert FAKE_TOKEN not in text
    assert FAKE_SMTP_PASSWORD not in text
    assert FAKE_TOKEN.split(":")[1] not in text
    assert "<set>" in text


def test_default_factory_builds_only_what_is_configured() -> None:
    assert dict(default_channels_factory(ChannelConfig(None, None, None))) == {}
    telegram = default_channels_factory(ChannelConfig(FAKE_TOKEN, None, None))
    assert set(telegram) == {"tg_admin", "tg_user"}
    mail = default_channels_factory(ChannelConfig(None, SMTP, FAKE_SMTP_PASSWORD))
    assert set(mail) == {"email_admin", "email_user"}
    both = default_channels_factory(ChannelConfig(FAKE_TOKEN, SMTP, FAKE_SMTP_PASSWORD))
    assert len(both) == 4


def test_default_factory_survives_a_malformed_token(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.ERROR)
    channels = default_channels_factory(ChannelConfig("not-a-token-0123456789", None, None))
    assert dict(channels) == {}
    assert "not-a-token-0123456789" not in caplog.text


# ---------------------------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------------------------


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


class Factory:
    """A channels factory that records the configs it was asked to build from."""

    def __init__(self, channel: Channel | None = None) -> None:
        self.channel: Any = channel if channel is not None else RecordingChannel()
        self.configs: list[ChannelConfig] = []

    def __call__(self, config: ChannelConfig) -> Mapping[str, Channel]:
        self.configs.append(config)
        return {"tg_admin": self.channel, "email_admin": self.channel}


def make_loop(
    sm: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    factory: Factory,
    *,
    box: SecretBox | None = None,
    smtp: Smtp | None = SMTP,
    recipients: Any = admin_recipients,
) -> SenderLoop:
    return SenderLoop(sm, clock, recipients, secret_box=box, smtp=smtp, channels_factory=factory)


async def add_pending(
    sm: async_sessionmaker[AsyncSession],
    n: int,
    *,
    channel: str = "tg_admin",
    not_before: int = T0,
) -> int:
    async with write_tx(sm) as session:
        row = Notification(
            channel=channel,
            recipient="123456789",
            template_key="admin.alert_fired",
            context_json="{}",
            body=f"message {n}",
            dedup_key=f"test:{n}",
            status="pending",
            not_before=not_before,
            created_at=T0,
        )
        session.add(row)
        await session.flush()
        return row.id


async def put_secret(
    sm: async_sessionmaker[AsyncSession], box: SecretBox, key: str, value: str
) -> None:
    blob = box.seal(value, secret_context(key))
    async with write_tx(sm) as session:
        existing = await session.get(Setting, key)
        if existing is None:
            session.add(
                Setting(key=key, value_json=None, value_enc=blob, updated_at=T0, updated_by="t")
            )
        else:
            existing.value_enc = blob


async def status_of(sm: async_sessionmaker[AsyncSession], note_id: int) -> str:
    async with sm() as session:
        row = await session.get(Notification, note_id)
        assert row is not None
        return row.status


# ---------------------------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------------------------


async def test_step_sends_due_notifications_through_the_channel(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory)
    first = await add_pending(sessionmaker, 1)
    second = await add_pending(sessionmaker, 2)
    assert await loop.step() is True
    assert factory.channel.bodies == ["message 1", "message 2"]
    assert await status_of(sessionmaker, first) == "sent"
    assert await status_of(sessionmaker, second) == "sent"
    assert loop.last_report is not None
    assert loop.last_report.sent == 2


async def test_nothing_is_sent_before_not_before(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory)
    note = await add_pending(sessionmaker, 1, not_before=T0 + 5)
    await loop.step()
    assert await status_of(sessionmaker, note) == "pending"
    clock.advance(5)  # exactly due
    await loop.step()
    assert await status_of(sessionmaker, note) == "sent"


async def test_the_channel_is_called_with_no_write_transaction_open(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory)
    await add_pending(sessionmaker, 1)
    await loop.step()
    assert factory.channel.in_write_tx_during_send == [False]


async def test_step_inside_a_write_transaction_is_refused(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    loop = make_loop(sessionmaker, clock, Factory())
    async with write_tx(sessionmaker):
        with pytest.raises(RuntimeError, match="notification sender is forbidden inside write_tx"):
            await loop.step()


async def test_a_transient_channel_failure_is_retried_on_the_schedule(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    channel = RecordingChannel()
    channel.fail_with = ChannelError("transient", "down")
    loop = make_loop(sessionmaker, clock, Factory(channel))
    note = await add_pending(sessionmaker, 1)
    assert await loop.step() is True  # the loop is fine; the message is not
    (row,) = await notifications(sessionmaker)
    assert (row.status, row.attempts, row.next_attempt_at) == ("pending", 1, T0 + 60)
    channel.fail_with = None
    clock.advance(59)
    await loop.step()
    assert await status_of(sessionmaker, note) == "pending"
    clock.advance(1)
    await loop.step()
    assert await status_of(sessionmaker, note) == "sent"


async def test_recipients_factory_is_consulted_on_every_cycle(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    calls: list[int] = []

    def recipients() -> AdminRecipients:
        calls.append(1)
        return admin_recipients()

    loop = make_loop(sessionmaker, clock, Factory(), recipients=recipients)
    await loop.step()
    await loop.step()
    assert len(calls) == 2


# ---------------------------------------------------------------------------------------------
# Persistent channels
# ---------------------------------------------------------------------------------------------


async def test_channels_are_built_once_not_per_cycle(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory)
    for _ in range(5):
        await loop.step()
    assert len(factory.configs) == 1
    assert loop.builds == 1
    first = await loop.channels()
    assert await loop.channels() is first


async def test_the_decrypted_secrets_reach_the_factory(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    box = SecretBox(KEY)
    await put_secret(sessionmaker, box, BOT_TOKEN_KEY, FAKE_TOKEN)
    await put_secret(sessionmaker, box, SMTP_PASSWORD_KEY, FAKE_SMTP_PASSWORD)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory, box=box)
    await loop.step()
    (config,) = factory.configs
    assert config.bot_token == FAKE_TOKEN
    assert config.smtp_password == FAKE_SMTP_PASSWORD
    assert config.smtp == SMTP


async def test_a_changed_token_rebuilds_the_channels(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    box = SecretBox(KEY)
    await put_secret(sessionmaker, box, BOT_TOKEN_KEY, FAKE_TOKEN)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory, box=box)
    await loop.step()
    await loop.step()
    assert len(factory.configs) == 1
    new_token = "987654321:AAOtherFakeToken_0123456789abcdefg"
    await put_secret(sessionmaker, box, BOT_TOKEN_KEY, new_token)
    await loop.step()
    await loop.step()
    assert [c.bot_token for c in factory.configs] == [FAKE_TOKEN, new_token]
    assert loop.builds == 2


async def test_resaving_the_same_token_rebuilds_because_the_blob_changed(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    box = SecretBox(KEY)
    await put_secret(sessionmaker, box, BOT_TOKEN_KEY, FAKE_TOKEN)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory, box=box)
    await loop.step()
    await put_secret(sessionmaker, box, BOT_TOKEN_KEY, FAKE_TOKEN)  # fresh nonce
    await loop.step()
    assert len(factory.configs) == 2


async def test_removing_a_secret_rebuilds_without_it(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    box = SecretBox(KEY)
    await put_secret(sessionmaker, box, SMTP_PASSWORD_KEY, FAKE_SMTP_PASSWORD)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, factory, box=box)
    await loop.step()
    async with write_tx(sessionmaker) as session:
        row = await session.get(Setting, SMTP_PASSWORD_KEY)
        assert row is not None
        await session.delete(row)
    await loop.step()
    assert [c.smtp_password for c in factory.configs] == [FAKE_SMTP_PASSWORD, None]


async def test_a_secret_that_cannot_be_decrypted_disables_only_that_channel(
    sessionmaker: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await put_secret(sessionmaker, SecretBox(KEY), BOT_TOKEN_KEY, FAKE_TOKEN)
    factory = Factory()
    wrong = SecretBox(bytes(reversed(range(32))))
    loop = make_loop(sessionmaker, clock, factory, box=wrong)
    caplog.set_level(logging.WARNING)
    assert await loop.step() is True  # the loop does not die
    await loop.step()
    assert factory.configs[0].bot_token is None
    assert len(factory.configs) == 1  # not retried every 5 seconds
    assert BOT_TOKEN_KEY in caplog.text
    assert FAKE_TOKEN not in caplog.text


async def test_without_a_secret_box_nothing_is_decrypted(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    await put_secret(sessionmaker, SecretBox(KEY), BOT_TOKEN_KEY, FAKE_TOKEN)
    factory = Factory()
    await make_loop(sessionmaker, clock, factory, box=None).step()
    assert factory.configs[0].bot_token is None


async def test_planted_secrets_stay_out_of_logs_and_the_database(
    sessionmaker: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    box = SecretBox(KEY)
    await put_secret(sessionmaker, box, BOT_TOKEN_KEY, FAKE_TOKEN)
    await put_secret(sessionmaker, box, SMTP_PASSWORD_KEY, FAKE_SMTP_PASSWORD)
    channel = RecordingChannel()
    # a real channel scrubs its own credentials before it builds the error (see channels/email.py)
    channel.fail_with = ChannelError(
        "transient",
        scrub_text(f"boom {FAKE_TOKEN} {FAKE_SMTP_PASSWORD}", FAKE_TOKEN, FAKE_SMTP_PASSWORD),
    )
    loop = make_loop(sessionmaker, clock, Factory(channel), box=box)
    await add_pending(sessionmaker, 1)
    caplog.set_level(logging.DEBUG)
    await loop.step()
    await loop.step()
    assert FAKE_TOKEN not in caplog.text
    assert FAKE_TOKEN.split(":")[1] not in caplog.text
    assert FAKE_SMTP_PASSWORD not in caplog.text
    for row in await notifications(sessionmaker):
        assert FAKE_TOKEN not in (row.last_error or "")
        assert FAKE_TOKEN.split(":")[1] not in (row.last_error or "")
    async with sessionmaker() as session:
        plain = (await session.scalars(select(Setting.value_json))).all()
    assert not any(FAKE_TOKEN in (v or "") for v in plain)


# ---------------------------------------------------------------------------------------------
# A busy database
# ---------------------------------------------------------------------------------------------


def locked() -> OperationalError:
    return OperationalError("update notifications", {}, Exception("database is locked"))


async def test_a_locked_database_makes_the_step_report_false_not_raise(
    sessionmaker: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    loop = make_loop(sessionmaker, clock, Factory())
    real = notify.run_sender_once
    attempts = 0

    async def flaky(*args: Any, **kwargs: Any) -> Any:
        nonlocal attempts
        attempts += 1
        if attempts <= 2:
            raise locked()
        return await real(*args, **kwargs)

    monkeypatch.setattr(notify, "run_sender_once", flaky)
    caplog.set_level(logging.WARNING)
    note = await add_pending(sessionmaker, 1)
    assert await loop.step() is False
    assert await loop.step() is False
    assert await status_of(sessionmaker, note) == "pending"
    assert await loop.step() is True  # recovered
    assert await status_of(sessionmaker, note) == "sent"
    assert "database busy" in caplog.text
    assert "OperationalError" in caplog.text


async def test_a_locked_database_while_reading_the_settings_is_also_handled(
    sessionmaker: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = make_loop(sessionmaker, clock, Factory())

    def boom(_sm: Any) -> Any:
        raise locked()

    monkeypatch.setattr(notify, "read_session", boom)
    assert await loop.step() is False


async def test_a_timeout_counts_as_a_busy_database(
    sessionmaker: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = make_loop(sessionmaker, clock, Factory())

    async def slow(*_a: Any, **_k: Any) -> Any:
        raise TimeoutError

    monkeypatch.setattr(notify, "run_sender_once", slow)
    assert await loop.step() is False


async def test_a_programming_error_is_not_swallowed(
    sessionmaker: async_sessionmaker[AsyncSession],
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop = make_loop(sessionmaker, clock, Factory())

    async def bug(*_a: Any, **_k: Any) -> Any:
        raise ValueError("bug")

    monkeypatch.setattr(notify, "run_sender_once", bug)
    with pytest.raises(ValueError, match="bug"):
        await loop.step()


# ---------------------------------------------------------------------------------------------
# Cancellation
# ---------------------------------------------------------------------------------------------


class Hanging:
    def __init__(self) -> None:
        self.started = asyncio.Event()

    async def send(self, _message: Any) -> str | None:
        self.started.set()
        await asyncio.Event().wait()
        return None


async def test_cancelling_a_step_returns_the_unattempted_rows_to_the_queue(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    hanging = Hanging()
    loop = make_loop(sessionmaker, clock, Factory(hanging))
    first = await add_pending(sessionmaker, 1)
    second = await add_pending(sessionmaker, 2)
    task = asyncio.create_task(loop.step())
    await hanging.started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert await status_of(sessionmaker, first) == "sending"  # in flight: may have been delivered
    assert await status_of(sessionmaker, second) == "pending"  # never tried: safe to resend


# ---------------------------------------------------------------------------------------------
# One sender per process
# ---------------------------------------------------------------------------------------------


async def test_only_one_sender_may_run_in_a_process(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    one = make_loop(sessionmaker, clock, Factory())
    two = make_loop(sessionmaker, clock, Factory())
    with one.claim(), pytest.raises(RuntimeError, match="already running"), two.claim():
        pass
    with two.claim():  # released again after the first one ended
        pass


async def test_the_claim_is_released_when_the_loop_fails(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    one = make_loop(sessionmaker, clock, Factory())
    two = make_loop(sessionmaker, clock, Factory())
    with pytest.raises(ValueError, match="x"), one.claim():
        raise ValueError("x")
    with two.claim():
        pass


async def test_the_same_loop_can_reclaim_after_a_restart(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    one = make_loop(sessionmaker, clock, Factory())
    for _ in range(3):  # the supervisor restarts the loop
        with one.claim():
            pass
    assert notify.SenderLoop._claimed_by is None


async def test_the_same_loop_cannot_claim_twice_at_once(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    one = make_loop(sessionmaker, clock, Factory())
    with one.claim(), pytest.raises(RuntimeError, match="already running"), one.claim():
        pass
    assert notify.SenderLoop._claimed_by is None


async def test_the_claim_limit_is_passed_to_the_sender(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    factory = Factory()
    loop = SenderLoop(sessionmaker, clock, admin_recipients, channels_factory=factory, limit=1)
    first = await add_pending(sessionmaker, 1)
    second = await add_pending(sessionmaker, 2)
    await loop.step()
    assert await status_of(sessionmaker, first) == "sent"
    assert await status_of(sessionmaker, second) == "pending"
    await loop.step()
    assert await status_of(sessionmaker, second) == "sent"


async def test_the_send_timeout_is_passed_to_the_sender(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    loop = SenderLoop(
        sessionmaker,
        clock,
        admin_recipients,
        channels_factory=Factory(Hanging()),
        send_timeout_s=0.05,
    )
    note = await add_pending(sessionmaker, 1)
    assert await asyncio.wait_for(loop.step(), timeout=5) is True  # the hung call was cut off
    (row,) = await notifications(sessionmaker)
    assert (row.id, row.status, row.attempts) == (note, "pending", 1)
