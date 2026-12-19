"""Unit tests for mtpanel.logging_setup (design section 11.5)."""

from __future__ import annotations

import io
import logging
from collections.abc import Iterator

import pytest

from mtpanel.logging_setup import LOG_FORMAT, NOISY_LOGGERS, setup_logging
from mtpanel.redact import RedactingFilter

SECRET = "00112233445566778899aabbccddeeff"
BOT_TOKEN = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX"
TOUCHED_LOGGERS = (*NOISY_LOGGERS, "uvicorn", "uvicorn.error", "uvicorn.asgi", "uvicorn.access")


def own_handlers(root: logging.Logger) -> list[logging.Handler]:
    return [h for h in root.handlers if getattr(h, "_mtpanel_handler", False)]


def redacting_filters(handler: logging.Handler) -> list[RedactingFilter]:
    return [f for f in handler.filters if isinstance(f, RedactingFilter)]


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    """setup_logging mutates process-global state; put everything back after each test."""
    root = logging.getLogger()
    saved_handlers = list(root.handlers)
    saved_level = root.level
    saved_filters = {h: list(h.filters) for h in saved_handlers}
    saved = {
        name: (lg.level, lg.propagate, lg.disabled, list(lg.handlers))
        for name in TOUCHED_LOGGERS
        for lg in (logging.getLogger(name),)
    }
    yield
    for handler in list(root.handlers):
        if handler not in saved_handlers:
            root.removeHandler(handler)
    for handler in saved_handlers:
        # Never re-attach a handler that is gone: pytest removes its own per-phase capture
        # handlers between setup, call and teardown, and re-adding the setup-phase one here would
        # leave a stale handler on the root logger for every later test.
        if handler in root.handlers:
            handler.filters[:] = saved_filters[handler]
    root.setLevel(saved_level)
    for name, (level, propagate, disabled, handlers) in saved.items():
        lg = logging.getLogger(name)
        lg.setLevel(level)
        lg.propagate = propagate
        lg.disabled = disabled
        lg.handlers[:] = handlers


def test_output_format_has_no_timestamp() -> None:
    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    logging.getLogger("mtpanel.worker").info("started node=%d", 3)
    assert stream.getvalue() == "INFO mtpanel.worker: started node=3\n"
    assert LOG_FORMAT == "%(levelname)s %(name)s: %(message)s"
    assert "asctime" not in LOG_FORMAT


def test_records_from_any_logger_are_redacted_at_the_root_handler() -> None:
    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    for name in (
        "mtpanel",
        "mtpanel.web.routes",
        "some.third.party.lib",
        "aiogram.dispatcher",
        "root-less",
    ):
        logging.getLogger(name).warning("secret=%s link=tg://proxy?x=1&secret=ee%s", SECRET, SECRET)
    logging.getLogger().warning("direct on root: %s", SECRET)
    out = stream.getvalue()
    assert SECRET not in out
    assert out.count("[REDACTED]") == 11
    assert out.count("\n") == 6


def test_bot_token_in_a_third_party_warning_is_redacted() -> None:
    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    logging.getLogger("httpx").warning(
        "Request failed: https://api.telegram.org/bot%s/getMe", BOT_TOKEN
    )
    out = stream.getvalue()
    assert BOT_TOKEN not in out
    assert "AAHdq" not in out
    assert "https://api.telegram.org/bot[REDACTED]/getMe" in out


def test_exception_tracebacks_are_redacted() -> None:
    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    try:
        raise RuntimeError(f"node rejected secret={SECRET}")
    except RuntimeError:
        logging.getLogger("mtpanel.worker.reconciler").exception("sync failed")
    out = stream.getvalue()
    assert SECRET not in out
    assert out.startswith("ERROR mtpanel.worker.reconciler: sync failed\nTraceback")
    assert "RuntimeError: node rejected secret=[REDACTED]" in out


def test_level_is_applied_and_case_insensitive() -> None:
    stream = io.StringIO()
    setup_logging("warning", stream=stream)
    log = logging.getLogger("mtpanel.levels")
    log.info("hidden")
    log.warning("shown")
    assert stream.getvalue() == "WARNING mtpanel.levels: shown\n"
    assert logging.getLogger().level == logging.WARNING

    setup_logging("DEBUG", stream=stream)
    assert logging.getLogger().level == logging.DEBUG
    log.debug("now visible")
    assert "DEBUG mtpanel.levels: now visible\n" in stream.getvalue()


@pytest.mark.parametrize(
    ("name", "numeric"),
    [
        ("DEBUG", logging.DEBUG),
        ("info", logging.INFO),
        ("Warning", logging.WARNING),
        ("WARN", logging.WARNING),
        ("error", logging.ERROR),
        ("CRITICAL", logging.CRITICAL),
        ("  info  ", logging.INFO),
    ],
)
def test_level_names(name: str, numeric: int) -> None:
    setup_logging(name, stream=io.StringIO())
    assert logging.getLogger().level == numeric


@pytest.mark.parametrize("bad", ["", "VERBOSE", "NOTSET", "10", "TRACE", "info!"])
def test_unknown_level_is_rejected_without_side_effects(bad: str) -> None:
    root = logging.getLogger()
    before_handlers = list(root.handlers)
    before_level = root.level
    with pytest.raises(ValueError, match="unknown log level"):
        setup_logging(bad, stream=io.StringIO())
    assert root.handlers == before_handlers
    assert root.level == before_level


def test_default_level_is_info() -> None:
    stream = io.StringIO()
    setup_logging(stream=stream)
    assert logging.getLogger().level == logging.INFO
    logging.getLogger("mtpanel.default").debug("hidden")
    logging.getLogger("mtpanel.default").info("shown")
    assert stream.getvalue() == "INFO mtpanel.default: shown\n"


def test_default_stream_is_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging("INFO")
    logging.getLogger("mtpanel.stderr").info("to stderr secret=%s", SECRET)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "INFO mtpanel.stderr: to stderr secret=[REDACTED]\n"


def test_default_handler_follows_a_replaced_sys_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = io.StringIO(), io.StringIO()
    monkeypatch.setattr("sys.stderr", first)
    setup_logging("INFO")
    logging.getLogger("mtpanel.swap").info("one")
    first.close()  # e.g. a per-test capture object that is closed afterwards
    monkeypatch.setattr("sys.stderr", second)
    logging.getLogger("mtpanel.swap").info("two")
    assert second.getvalue() == "INFO mtpanel.swap: two\n"


def test_noisy_libraries_are_capped_at_warning_even_in_debug() -> None:
    stream = io.StringIO()
    setup_logging("DEBUG", stream=stream)
    for name in NOISY_LOGGERS:
        logger = logging.getLogger(name)
        assert logger.level == logging.WARNING
        assert logger.getEffectiveLevel() == logging.WARNING
        logger.debug("debug from %s", name)
        logger.info("info from %s", name)
        logging.getLogger(f"{name}.child").info("child info from %s", name)
        logger.warning("warning from %s", name)
    out = stream.getvalue()
    assert "debug from" not in out
    assert "info from" not in out
    for name in NOISY_LOGGERS:
        assert f"WARNING {name}: warning from {name}\n" in out


def test_noisy_loggers_list_matches_the_design() -> None:
    assert set(NOISY_LOGGERS) == {"httpx", "httpcore", "asyncssh", "aiosmtplib"}


def test_uvicorn_access_logger_is_disabled() -> None:
    stream = io.StringIO()
    leftover = io.StringIO()
    access = logging.getLogger("uvicorn.access")
    access.addHandler(logging.StreamHandler(leftover))  # as uvicorn's own dictConfig would
    access.propagate = True
    setup_logging("DEBUG", stream=stream)
    assert access.disabled is True
    assert access.propagate is False
    assert access.handlers == []
    assert not access.isEnabledFor(logging.CRITICAL)
    access.error('1.2.3.4 - "GET /admin/login?token=abc HTTP/1.1" 200')
    access.critical("even critical access lines are dropped")
    assert stream.getvalue() == ""
    assert leftover.getvalue() == ""


def test_real_uvicorn_config_with_log_config_none_keeps_access_off_and_redacts() -> None:
    import uvicorn

    async def app(scope: object, receive: object, send: object) -> None:
        return None

    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    # Config.__init__ runs uvicorn's own configure_logging(): it must neither re-enable the access
    # logger nor give uvicorn.error a handler that bypasses the root handler's filter.
    uvicorn.Config(app, log_config=None, log_level="debug", access_log=True)
    access = logging.getLogger("uvicorn.access")
    assert access.disabled
    access.info('%s - "GET /x?secret=%s HTTP/1.1" 200', "1.2.3.4", SECRET)
    logging.getLogger("uvicorn.error").info("worker secret=%s", SECRET)
    assert stream.getvalue() == "INFO uvicorn.error: worker secret=[REDACTED]\n"


def test_uvicorn_default_log_config_followed_by_setup_logging_is_redacted(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # What the systemd units do: ``uvicorn ... --factory`` configures logging with its own default
    # dictConfig (own stderr handlers, no filter) and only then imports the app, whose factory
    # calls setup_logging().
    import uvicorn

    async def app(scope: object, receive: object, send: object) -> None:
        return None

    uvicorn.Config(app, access_log=False)
    setup_logging("INFO", stream=io.StringIO())
    logging.getLogger("uvicorn.error").error("Exception in ASGI application secret=%s", SECRET)
    logging.getLogger("uvicorn.access").info('127.0.0.1 - "GET /x?secret=%s HTTP/1.1" 200', SECRET)
    err = capsys.readouterr().err
    assert SECRET not in err
    assert "Exception in ASGI application secret=[REDACTED]" in err
    assert "GET" not in err  # the access log stays off
    for name in ("uvicorn", "uvicorn.error", "uvicorn.asgi"):
        for handler in logging.getLogger(name).handlers:
            assert len(redacting_filters(handler)) == 1


def test_other_uvicorn_loggers_still_work() -> None:
    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    logging.getLogger("uvicorn.error").info("Started server process [1]")
    assert stream.getvalue() == "INFO uvicorn.error: Started server process [1]\n"


def test_setup_is_idempotent() -> None:
    root = logging.getLogger()
    stream = io.StringIO()
    for _ in range(4):
        setup_logging("INFO", stream=stream)
    handlers = own_handlers(root)
    assert len(handlers) == 1
    for handler in root.handlers:
        assert len(redacting_filters(handler)) == 1
    logging.getLogger("mtpanel.idem").info("once")
    assert stream.getvalue() == "INFO mtpanel.idem: once\n"  # not duplicated
    access = logging.getLogger("uvicorn.access")
    assert access.disabled
    assert logging.getLogger("httpx").level == logging.WARNING


def test_repeated_setup_replaces_the_stream_and_level() -> None:
    first, second = io.StringIO(), io.StringIO()
    setup_logging("INFO", stream=first)
    setup_logging("ERROR", stream=second)
    log = logging.getLogger("mtpanel.replace")
    log.info("dropped")
    log.error("goes to the second stream only")
    assert first.getvalue() == ""
    assert second.getvalue() == "ERROR mtpanel.replace: goes to the second stream only\n"
    assert len(own_handlers(logging.getLogger())) == 1


def test_existing_root_handlers_get_the_filter_too() -> None:
    root = logging.getLogger()
    foreign_stream = io.StringIO()
    foreign = logging.StreamHandler(foreign_stream)
    foreign.setFormatter(logging.Formatter("%(message)s"))
    root.addHandler(foreign)
    own = io.StringIO()
    setup_logging("INFO", stream=own)
    setup_logging("INFO", stream=own)
    assert len(redacting_filters(foreign)) == 1
    logging.getLogger("mtpanel.foreign").warning("secret=%s", SECRET)
    assert foreign_stream.getvalue() == "secret=[REDACTED]\n"
    assert SECRET not in own.getvalue()


def test_existing_uvicorn_handlers_get_the_filter() -> None:
    uvicorn_stream = io.StringIO()
    handler = logging.StreamHandler(uvicorn_stream)
    uvicorn_logger = logging.getLogger("uvicorn.error")
    uvicorn_logger.addHandler(handler)
    uvicorn_logger.propagate = False
    setup_logging("INFO", stream=io.StringIO())
    assert len(redacting_filters(handler)) == 1
    uvicorn_logger.error("startup failed secret=%s", SECRET)
    assert SECRET not in uvicorn_stream.getvalue()
    assert "[REDACTED]" in uvicorn_stream.getvalue()


def test_filter_sits_on_the_handler_not_on_a_logger() -> None:
    setup_logging("INFO", stream=io.StringIO())
    root = logging.getLogger()
    assert not any(isinstance(f, RedactingFilter) for f in root.filters)
    (handler,) = own_handlers(root)
    assert len(redacting_filters(handler)) == 1


def test_logging_errors_never_escape_to_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    logging.getLogger("mtpanel.bad").info("count %d secret=%s", "oops", SECRET)
    err = capsys.readouterr().err
    assert "Logging error" not in err
    assert SECRET not in err
    assert SECRET not in stream.getvalue()
