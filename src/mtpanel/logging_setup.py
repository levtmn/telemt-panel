"""Process-wide logging configuration (design section 11.5).

``setup_logging`` is called once at the start of every panel process (web, worker, CLI). Output
goes to stderr, which systemd forwards to journald, so lines carry no timestamp or pid of their own.
Redaction is attached to the root *handler* so that records from every logger that propagates to
the root are covered, including third-party ones.

Operational notes:

* Start uvicorn with ``log_config=None`` so that its loggers propagate to the root handler; if a
  uvicorn logger already has handlers of its own, ``setup_logging`` adds the redacting filter to
  them as well.
* The ``uvicorn.access`` logger is switched off completely: access lines contain URLs and client
  IPs, and the panel has its own audit log.
"""

from __future__ import annotations

import logging
import sys
from typing import TextIO

from mtpanel.redact import RedactingFilter

__all__ = ["LOG_FORMAT", "NOISY_LOGGERS", "setup_logging"]

#: journald adds its own timestamp, so the format has none.
LOG_FORMAT = "%(levelname)s %(name)s: %(message)s"

#: Libraries whose DEBUG/INFO output carries URLs, headers or host details.
NOISY_LOGGERS = ("httpx", "httpcore", "asyncssh", "aiosmtplib")

_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.asgi")
_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "WARN": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}
_OWN_HANDLER_ATTR = "_mtpanel_handler"


class _StderrHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """StreamHandler bound to whatever ``sys.stderr`` is *at emit time*.

    A plain ``StreamHandler()`` keeps the ``sys.stderr`` object of the moment it was created; when
    that object is later replaced or closed (test capture, a supervisor re-opening stderr) every
    record would hit a dead stream. Same approach as ``logging.lastResort``.
    """

    def __init__(self) -> None:
        logging.Handler.__init__(self)

    @property
    def stream(self) -> TextIO:
        return sys.stderr


def _parse_level(level: str) -> int:
    try:
        return _LEVELS[level.strip().upper()]
    except (KeyError, AttributeError):
        raise ValueError(
            f"unknown log level {level!r}; expected one of {', '.join(sorted(_LEVELS))}"
        ) from None


def _ensure_redacting(handler: logging.Handler) -> None:
    if not any(isinstance(f, RedactingFilter) for f in handler.filters):
        handler.addFilter(RedactingFilter())


def setup_logging(level: str = "INFO", *, stream: TextIO | None = None) -> None:
    """Configure the root logger; safe to call repeatedly (it converges to the same state).

    * one panel handler on the root logger writing ``LEVEL logger: message`` to ``stream``
      (default ``sys.stderr``); a previous panel handler is replaced, never duplicated;
    * a :class:`~mtpanel.redact.RedactingFilter` on that handler and on every other handler that
      is already attached to the root logger (and to existing uvicorn loggers' handlers);
    * ``WARNING`` for httpx, httpcore, asyncssh and aiosmtplib;
    * ``uvicorn.access`` disabled.

    Raises ``ValueError`` for an unknown level name.
    """
    numeric = _parse_level(level)
    root = logging.getLogger()

    for old in [h for h in root.handlers if getattr(h, _OWN_HANDLER_ATTR, False)]:
        root.removeHandler(old)
        old.close()

    handler: logging.Handler = _StderrHandler() if stream is None else logging.StreamHandler(stream)
    setattr(handler, _OWN_HANDLER_ATTR, True)
    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    root.addHandler(handler)
    root.setLevel(numeric)

    for existing in root.handlers:
        _ensure_redacting(existing)
    for name in _UVICORN_LOGGERS:
        for existing in logging.getLogger(name).handlers:
            _ensure_redacting(existing)

    for name in NOISY_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)

    access = logging.getLogger("uvicorn.access")
    access.handlers.clear()
    access.propagate = False
    access.setLevel(logging.CRITICAL + 1)
    access.disabled = True
