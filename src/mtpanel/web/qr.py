"""QR codes as ``data:`` URIs (design 3 and 11.2: "The QR code is SVG").

The user card shows one QR code per proxy link. It is rendered server-side by ``segno`` into a
small SVG and embedded as ``<img src="data:image/svg+xml;base64,...">``: the CSP allows
``img-src 'self' data:`` and forbids inline script/style, and an ``<img>`` is never able to run
script, whatever the SVG contains. Nothing is fetched from another origin and nothing is stored.

Rules
-----
* Black modules on a white background (maximum contrast, also in the dark theme) with a quiet zone
  of 4 modules, the width the QR specification asks for.
* Never a Micro QR code (phone cameras do not read them), whatever the length of the text.
* Error correction level M, not raised automatically, so the same text always gives the same image.
* Deterministic: no timestamps, random ids or version strings in the output.
* Bounded: ``scale`` is 1..20 pixels per module and the text at most :data:`MAX_TEXT_LEN`
  characters, so a hostile or accidental huge value cannot produce a megabyte of markup.

The text is a link that contains a user's secret. This module neither logs nor keeps it.
"""

from __future__ import annotations

import base64
import io
from typing import Final

import segno

__all__ = ["MAX_SCALE", "MAX_TEXT_LEN", "QUIET_ZONE", "qr_svg_data_uri"]

#: Quiet zone width in modules (the QR specification requires at least 4).
QUIET_ZONE: Final = 4
#: Largest ``scale`` (pixels per module).
MAX_SCALE: Final = 20
#: Longest text that is encoded. A proxy link is about 150 characters.
MAX_TEXT_LEN: Final = 1024

_DARK: Final = "#000000"
_LIGHT: Final = "#ffffff"
_ERROR_LEVEL: Final = "m"


def qr_svg_data_uri(text: str, *, scale: int = 6) -> str:
    """The QR code of ``text`` as ``data:image/svg+xml;base64,...``.

    ``scale`` is the size of one module in pixels (1..:data:`MAX_SCALE`). Raises ``ValueError``
    for an empty or blank text, a text longer than :data:`MAX_TEXT_LEN`, a ``scale`` outside the
    range or a text that does not fit into a QR code, and ``TypeError`` for a non-``str`` text.
    """
    if not isinstance(text, str):
        raise TypeError("QR text must be a str")
    if isinstance(scale, bool) or not isinstance(scale, int) or not 1 <= scale <= MAX_SCALE:
        raise ValueError(f"QR scale must be an integer from 1 to {MAX_SCALE}")
    if not text.strip():
        raise ValueError("QR text must not be empty")
    if len(text) > MAX_TEXT_LEN:
        raise ValueError(f"QR text is longer than {MAX_TEXT_LEN} characters")
    try:
        code = segno.make(text, error=_ERROR_LEVEL, micro=False, boost_error=False)
    except segno.DataOverflowError as exc:  # unreachable below MAX_TEXT_LEN; kept as a guard
        raise ValueError("QR text does not fit into a QR code") from exc
    buffer = io.BytesIO()
    code.save(
        buffer,
        kind="svg",
        scale=scale,
        border=QUIET_ZONE,
        dark=_DARK,
        light=_LIGHT,
        xmldecl=False,
        svgns=True,
        nl=False,
    )
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"
