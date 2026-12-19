"""Reading a whole file from standard input (``--telemt-toml -``).

The legacy ``/etc/telemt.toml`` is readable by root only and holds every user secret, so the
documented way to hand it over is ``sudo cat /etc/telemt.toml | mtpanel import legacy
--telemt-toml - ...``. The content is returned to the caller and nowhere else: it is never echoed,
logged or put into an error message.
"""

from __future__ import annotations

import sys
from typing import Final

__all__ = ["STDIN_MARK", "StdinError", "read_stdin_text"]

#: The command line value that means "read standard input".
STDIN_MARK: Final = "-"


class StdinError(Exception):
    """Standard input cannot be used; the message never contains any of its content."""


def read_stdin_text(limit: int) -> str:
    """The UTF-8 text of standard input, at most ``limit`` bytes (``StdinError`` otherwise).

    A terminal is refused (nothing was piped in) and so is an empty input (a failed ``sudo cat``
    must not look like a legacy file without users).
    """
    stream = sys.stdin
    try:
        if stream.isatty():
            raise StdinError("standard input is a terminal: pipe the file into the command")
        data = stream.buffer.read(limit + 1)
    except (OSError, ValueError, AttributeError) as exc:
        raise StdinError(f"cannot read standard input: {type(exc).__name__}") from None
    if len(data) > limit:
        raise StdinError(f"standard input is too large (more than {limit} bytes)")
    if not data.strip():
        raise StdinError("standard input is empty")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        # ``from None``: the chained exception would carry the whole input in ``exc.object``
        raise StdinError(f"standard input is not valid UTF-8 (byte offset {exc.start})") from None
