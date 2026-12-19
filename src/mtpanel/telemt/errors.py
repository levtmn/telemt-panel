"""Errors of the telemt management API client and the retry rules of design section 5.4.

Every failure of a call to a node is a :class:`TelemtError` with a stable :attr:`~TelemtError.kind`:

* ``transport``: timeout, connection refused or reset. Reaction: backoff.
* ``server``: 5xx, ``reload_in_progress``, a malformed or truncated body. Reaction: backoff.
* ``auth``: 401/403, after the current *and* the previous ``Authorization`` value were tried.
  Reaction: node status ``error``, alert, one probe every 10 minutes.
* ``bad_request``: 400 and the other 4xx that a retry cannot fix. Reaction: probe every
  10 minutes, alert.
* ``conflict``: 409. ``revision_conflict`` / ``config_patch_not_atomic``: up to 3 immediate
  retries, then backoff and an alert. ``user_exists`` / ``last_user_forbidden`` are answers, not
  failures: the caller branches on them and they are never retried.
* ``not_found``: 404. Not retried; the caller branches (``user()`` returns ``None``).

Safety rules
------------
An error never carries the response body, the request payload, a header or a URL query: the only
data it holds are the kind, the HTTP status, the telemt error ``code`` (a short ``snake_case``
token, validated; anything else is dropped) and an ``endpoint`` *template* such as
``"PATCH /v1/users/{name}"`` (no user name, no host). Messages are built by the client from these
parts only, so ``str(error)`` and ``repr(error)`` are safe to log, to store in
``node_user_state.last_error`` and to show in an alert.

Retry helpers
-------------
:func:`backoff_seconds` is the pure ``min(600, 5 * 2**(n-1)) * (1 +- 0.2)`` of the design (the
random source is an argument); :func:`retry_delay` and :func:`is_retryable` apply the table above
to an error. The caller (the reconciler) owns the attempt counter and the clock.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import ClassVar, Final, Literal, get_args

__all__ = [
    "BACKOFF_BASE_SECONDS",
    "BACKOFF_CAP_SECONDS",
    "BACKOFF_JITTER",
    "CONFLICT_IMMEDIATE_RETRIES",
    "ERROR_KINDS",
    "PERIODIC_RETRY_SECONDS",
    "ErrorKind",
    "TelemtAuthError",
    "TelemtBadRequest",
    "TelemtConflict",
    "TelemtError",
    "TelemtNotFound",
    "TelemtServerError",
    "TelemtTransportError",
    "backoff_seconds",
    "is_retryable",
    "retry_delay",
    "safe_error_code",
]

ErrorKind = Literal["transport", "server", "auth", "bad_request", "conflict", "not_found"]
ERROR_KINDS: Final[tuple[ErrorKind, ...]] = get_args(ErrorKind)

#: First backoff step, the cap before jitter, and the relative jitter (design 5.4).
BACKOFF_BASE_SECONDS: Final = 5.0
BACKOFF_CAP_SECONDS: Final = 600.0
BACKOFF_JITTER: Final = 0.2
#: ``auth`` and ``bad_request`` are probed at this fixed interval ("attempts every 10 min").
PERIODIC_RETRY_SECONDS: Final = 600.0
#: A 409 ``revision_conflict`` / ``config_patch_not_atomic`` is retried this many times at once.
CONFLICT_IMMEDIATE_RETRIES: Final = 3

#: 409 codes that describe a final state of the node: retrying the same request cannot help.
_DETERMINISTIC_CONFLICT_CODES: Final = frozenset({"user_exists", "last_user_forbidden"})
#: 5 * 2**16 is far beyond the cap; limiting the exponent keeps the integers small for any attempt.
_MAX_EXPONENT: Final = 16

# telemt error codes are Rust ``&'static str`` identifiers (``user_exists``, ``revision_conflict``).
# Anything else coming from a node is not trusted to be free of data and is dropped.
_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
# A 32-hex-digit run is a user secret (or an ad tag, or the head of an ``ee`` link) however it is
# spelled; lowercase hex that starts with a letter would otherwise pass ``_CODE_RE``.
_SECRET_LIKE_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)


def safe_error_code(value: object) -> str | None:
    """``value`` if it looks like a telemt error code (``[a-z][a-z0-9_]{0,63}``), else ``None``.

    A token that contains 32 hex digits in a row is dropped as well: no telemt code looks like
    that, and a secret echoed into the ``code`` field must not reach an exception message.
    """
    if isinstance(value, str) and _CODE_RE.fullmatch(value) and not _SECRET_LIKE_RE.search(value):
        return value
    return None


class TelemtError(Exception):
    """A call to a telemt node failed. The base class is treated as ``server`` (back off).

    ``message`` is composed of safe parts only (see the module docstring). ``status`` is the HTTP
    status when a response was received, ``code`` the telemt error code when the response had one,
    ``endpoint`` a ``"METHOD /path/{template}"`` string.
    """

    kind: ClassVar[ErrorKind] = "server"

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        endpoint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = safe_error_code(code)
        self.endpoint = endpoint

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(kind={self.kind!r}, status={self.status!r}, "
            f"code={self.code!r}, endpoint={self.endpoint!r})"
        )


class TelemtTransportError(TelemtError):
    """No usable HTTP response: timeout, refused/reset connection, protocol error."""

    kind: ClassVar[ErrorKind] = "transport"


class TelemtServerError(TelemtError):
    """The node answered with a server-side failure or with something that is not telemt's API."""

    kind: ClassVar[ErrorKind] = "server"


class TelemtAuthError(TelemtError):
    """401/403 after every configured ``Authorization`` value was tried.

    ``tried_previous`` is true when ``auth_header_prev`` was tried as well.
    """

    kind: ClassVar[ErrorKind] = "auth"

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        endpoint: str | None = None,
        tried_previous: bool = False,
    ) -> None:
        super().__init__(message, status=status, code=code, endpoint=endpoint)
        self.tried_previous = tried_previous


class TelemtBadRequest(TelemtError):
    """400 and the other 4xx statuses that retrying the same request will not fix."""

    kind: ClassVar[ErrorKind] = "bad_request"


class TelemtConflict(TelemtError):
    """409. ``code`` says which: ``user_exists``, ``last_user_forbidden``, ``revision_conflict``."""

    kind: ClassVar[ErrorKind] = "conflict"

    @property
    def user_exists(self) -> bool:
        return self.code == "user_exists"

    @property
    def last_user_forbidden(self) -> bool:
        return self.code == "last_user_forbidden"


class TelemtNotFound(TelemtError):
    """404. ``route`` is true when telemt reported an unknown *route* (a telemt too old for the
    call) rather than an unknown *user*; only a missing user is "the user is absent"."""

    kind: ClassVar[ErrorKind] = "not_found"

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        endpoint: str | None = None,
        route: bool = False,
    ) -> None:
        super().__init__(message, status=status, code=code, endpoint=endpoint)
        self.route = route

    @property
    def is_missing_user(self) -> bool:
        """True for telemt's ``not_found`` answer about a user (not about a route)."""
        return self.code == "not_found" and not self.route


# ---------------------------------------------------------------------------
# Retry rules (design 5.4)
# ---------------------------------------------------------------------------


def backoff_seconds(attempt: int, rand: Callable[[], float]) -> float:
    """``min(600, 5 * 2**(attempt-1)) * (1 +- 0.2)`` seconds before attempt ``attempt + 1``.

    ``attempt`` is the number of failures so far (``1`` after the first failure) and must be
    >= 1. ``rand`` returns a float in ``[0, 1]`` (``random.random``); the value is clamped, so any
    source keeps the result within ``base * [0.8, 1.2]``. The cap applies before the jitter, so
    the longest wait is 720 s. ``rand() == 0.5`` returns the exact base value.
    """
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise ValueError("attempt must be an integer >= 1")
    exponent = min(attempt - 1, _MAX_EXPONENT)
    base = min(BACKOFF_CAP_SECONDS, BACKOFF_BASE_SECONDS * 2.0**exponent)
    r = min(1.0, max(0.0, rand()))
    return base * (1.0 + BACKOFF_JITTER * (2.0 * r - 1.0))


def is_retryable(error: TelemtError) -> bool:
    """True when a later identical attempt can succeed without any change of the request.

    ``transport`` and ``server`` errors and the non-deterministic ``conflict`` codes. ``auth`` and
    ``bad_request`` need a human (or a rotated credential) and are only *probed* periodically, see
    :func:`retry_delay`; ``not_found`` and the deterministic conflicts (``user_exists``,
    ``last_user_forbidden``) are answers, not failures to retry.
    """
    if error.kind in ("transport", "server"):
        return True
    if error.kind == "conflict":
        return error.code not in _DETERMINISTIC_CONFLICT_CODES
    return False


def retry_delay(error: TelemtError, attempt: int, rand: Callable[[], float]) -> float | None:
    """Seconds to wait before the next attempt after ``attempt`` consecutive failures, or ``None``.

    * ``transport`` / ``server``: :func:`backoff_seconds`;
    * ``conflict`` (non-deterministic codes): ``0.0`` for the first
      :data:`CONFLICT_IMMEDIATE_RETRIES` failures, then backoff restarting at the first step;
    * ``auth`` / ``bad_request``: :data:`PERIODIC_RETRY_SECONDS` (the caller raises the alert);
    * ``not_found`` and the deterministic conflicts: ``None`` (do not retry).
    """
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise ValueError("attempt must be an integer >= 1")
    kind = error.kind
    if kind in ("transport", "server"):
        return backoff_seconds(attempt, rand)
    if kind == "conflict":
        if error.code in _DETERMINISTIC_CONFLICT_CODES:
            return None
        if attempt <= CONFLICT_IMMEDIATE_RETRIES:
            return 0.0
        return backoff_seconds(attempt - CONFLICT_IMMEDIATE_RETRIES, rand)
    if kind in ("auth", "bad_request"):
        return PERIODIC_RETRY_SECONDS
    return None
