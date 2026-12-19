"""Exceptions the web layer turns into HTTP responses (see ``mtpanel.web.app``)."""

from __future__ import annotations

__all__ = ["AuthRequired", "WebError"]


class AuthRequired(Exception):
    """Raised by the auth guard when the request has no valid session.

    The app handler answers with a ``303`` redirect to ``/login`` (and ``401`` plus ``HX-Redirect``
    for htmx requests).
    """


class WebError(Exception):
    """A deliberate error whose Russian ``message_ru`` is shown on the error page.

    Plain ``HTTPException`` details are *never* shown (they may carry internals); raise this when a
    status code and a user-facing sentence belong together.
    """

    def __init__(self, status_code: int, message_ru: str) -> None:
        super().__init__(f"{status_code}: {message_ru}")
        self.status_code = status_code
        self.message_ru = message_ru
