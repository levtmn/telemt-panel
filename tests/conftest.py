from __future__ import annotations

import logging
import os

import pytest

# CLI help is asserted as plain text. On GitHub Actions typer/rich force a colour terminal
# (GITHUB_ACTIONS is set), which splits option names with escape codes and wraps at 80 columns.
# These must be set before typer is imported, hence at conftest import time.
os.environ["_TYPER_FORCE_DISABLE_TERMINAL"] = "1"
os.environ["NO_COLOR"] = "1"
os.environ["TERM"] = "dumb"
os.environ["COLUMNS"] = "200"
os.environ.pop("FORCE_COLOR", None)
os.environ.pop("PY_COLORS", None)

pytest_plugins = ["tests.support.db", "tests.integration.fake_telemt.fixtures"]


@pytest.fixture(autouse=True)
def _allow_root_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    # The CLI refuses to run as root; the test container may be root.
    monkeypatch.setenv("MTPANEL_ALLOW_ROOT", "1")


@pytest.fixture(autouse=True)
def _restore_logging_state() -> object:
    """Tests that call setup_logging() mutate global logger state; restore it afterwards."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    # pytest keeps some of its handlers for the whole session: filters a test (or setup_logging)
    # attached to them must not outlive it, or they pile up and leak into unrelated tests.
    filters = {h: list(h.filters) for h in handlers}
    names = (
        "httpx",
        "httpcore",
        "asyncssh",
        "aiosmtplib",
        "uvicorn",
        "uvicorn.access",
        "uvicorn.error",
        "uvicorn.asgi",
    )
    saved = {
        n: (
            logging.getLogger(n).level,
            logging.getLogger(n).disabled,
            logging.getLogger(n).propagate,
            list(logging.getLogger(n).handlers),
        )
        for n in names
    }
    yield
    # Only drop what the test added. Resetting root.handlers to the list taken at setup would put
    # pytest's own per-phase capture handlers (already removed after the setup phase) back on the
    # root logger, one stale handler per test.
    for handler in list(root.handlers):
        if handler not in handlers and getattr(handler, "_mtpanel_handler", False):
            root.removeHandler(handler)
    for handler, saved_filters in filters.items():
        handler.filters[:] = saved_filters
    root.setLevel(level)
    for n, (lvl, disabled, prop, hs) in saved.items():
        lg = logging.getLogger(n)
        lg.setLevel(lvl)
        lg.disabled = disabled
        lg.propagate = prop
        lg.handlers[:] = hs
