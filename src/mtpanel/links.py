"""Proxy links and user-secret helpers (design sections 3 and 4.2).

Ported from the v1 panel (``v1-panel/app.py``: ``build_links``, ``SECRET_RE``,
``USER_NAME_RE``).
Every telemt instance shares the same users, so one user secret works on every entry point; the
links differ only in server, port and the fake-TLS domain the client puts in its SNI:

    tg://proxy?server=<host>&port=<port>&secret=ee<secret32><hex(tls_domain)>

``Link.url`` is byte-identical to the legacy output for every valid input (the importer checks
this for each user), see ``tests/unit/test_links.py``.

Secrets never reach logs through this module: nothing here logs, and error messages never contain
a secret.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import parse_qs, quote, urlsplit

__all__ = [
    "SECRET_RE",
    "USER_NAME_RE",
    "EntryPointLike",
    "Link",
    "build_links",
    "generate_secret",
    "is_valid_secret",
    "is_valid_username",
    "parse_secret_from_tg_link",
]

# Legacy patterns (``^[0-9a-fA-F]{32}$`` and ``^[A-Za-z0-9_.\-]{1,64}$``) with ``\Z`` instead of
# ``$``: ``$`` also matches before a trailing newline, so ``"<secret>\n"`` passed the legacy check
# and would have ended up inside a link. Everything the legacy pattern accepted *except* a
# trailing newline is still accepted.
SECRET_RE = re.compile(r"^[0-9a-fA-F]{32}\Z")
# "." and ".." match the character class but are never valid: an HTTP client normalises them away
# in a URL path (/v1/users/..), so telemt could not be addressed for such a user.
USER_NAME_RE = re.compile(r"^(?!\.{1,2}\Z)[A-Za-z0-9_.\-]{1,64}\Z")

_HEX32_RE = re.compile(r"[0-9a-f]{32}")
# ``ee`` (fake-TLS) or ``dd`` (padded) prefix + 32 hex + for ``ee`` the hex of the TLS domain.
_PREFIXED_SECRET_RE = re.compile(
    r"(?P<prefix>ee|dd)(?P<secret>[0-9a-f]{32})(?P<tail>(?:[0-9a-f]{2})*)"
)
_TG_WEB_HOSTS = frozenset({"t.me", "telegram.me", "telegram.dog"})
_MAX_INPUT_LEN = 4096


def is_valid_secret(secret: object) -> bool:
    """True for a 32-hex-character string (either case)."""
    return isinstance(secret, str) and SECRET_RE.match(secret) is not None


def is_valid_username(name: object) -> bool:
    """True for a telemt user name: ``[A-Za-z0-9_.-]{1,64}``."""
    return isinstance(name, str) and USER_NAME_RE.match(name) is not None


class EntryPointLike(Protocol):
    """What :func:`build_links` needs from an entry point (an ORM row, a dataclass, ...).

    Declared as read-only properties so frozen dataclasses and SQLAlchemy mapped classes satisfy it.
    """

    @property
    def label(self) -> str: ...

    @property
    def host(self) -> str: ...

    @property
    def port(self) -> int: ...

    @property
    def tls_domain(self) -> str: ...


@dataclass(frozen=True, slots=True)
class Link:
    """One shareable proxy link: the ``tg://`` form and the equivalent ``https://t.me`` form."""

    label: str
    url: str
    web_url: str
    host: str
    port: int
    tls_domain: str
    #: The admin marked the entry point "not for Russia" (shown last, with a note). Not a claim
    #: about any other link: nothing probes from inside Russia yet.
    ru_blocked: bool = False


def build_links(secret: str, entry_points: Iterable[EntryPointLike]) -> list[Link]:
    """All links for one user secret, in the order of ``entry_points``.

    An invalid secret (not exactly 32 hex characters) yields ``[]``. The secret's case is kept
    as given (legacy behaviour). A structurally invalid entry point (port outside 1..65535, empty
    host or TLS domain) raises ``ValueError``: handing users a broken link is worse than failing
    loudly, and entry points are validated on write, so this is a data-integrity error.

    ``Link.ru_blocked`` copies the entry point's ``ru_blocked`` mark (``False`` when it has none).

    ``host`` is percent-encoded only for characters outside ``[A-Za-z0-9_.~:\\[\\]-]``, i.e. never
    for an IP address or an ASCII hostname, so the result stays byte-identical to the legacy
    ``%s`` substitution while a hostile ``host`` cannot inject extra query parameters.
    """
    if not is_valid_secret(secret):
        return []
    links: list[Link] = []
    for ep in entry_points:
        host = ep.host
        port = int(ep.port)
        domain = ep.tls_domain
        if not host:
            raise ValueError(f"entry point {ep.label!r} has an empty host")
        if not domain:
            raise ValueError(f"entry point {ep.label!r} has an empty tls_domain")
        if not 1 <= port <= 65535:
            raise ValueError(f"entry point {ep.label!r} has an invalid port: {port}")
        # Same bytes as the legacy "server=%s&port=%d&secret=ee%s%s" % (...).
        server = quote(host, safe=":[]")
        query = f"server={server}&port={port}&secret=ee{secret}{domain.encode().hex()}"
        links.append(
            Link(
                label=ep.label,
                url=f"tg://proxy?{query}",
                web_url=f"https://t.me/proxy?{query}",
                host=host,
                port=port,
                tls_domain=domain,
                # not part of ``EntryPointLike``: other implementers (the importer) have no mark
                ru_blocked=bool(getattr(ep, "ru_blocked", False)),
            )
        )
    return links


def generate_secret() -> str:
    """A fresh user secret: 32 lowercase hex characters from the OS CSPRNG."""
    return secrets.token_hex(16)


def _secret_from_value(value: str) -> str | None:
    """Extract the 32-hex secret from a bare/prefixed secret string, or ``None``."""
    v = value.strip().lower()
    if _HEX32_RE.fullmatch(v):
        return v
    m = _PREFIXED_SECRET_RE.fullmatch(v)
    if m is None:
        return None
    if m["prefix"] == "dd" and m["tail"]:
        return None  # a "dd" secret carries no domain
    return m["secret"]


def _secret_from_url(text: str) -> str | None:
    candidate = text.replace("&amp;", "&")  # links pasted from HTML source
    if "://" not in candidate and candidate.lower().startswith(("t.me/", "telegram.me/")):
        candidate = "https://" + candidate
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme == "tg":
        # ``tg://proxy?...`` parses with netloc ``proxy``; ``tg:proxy?...`` with path ``proxy``.
        if (parts.netloc or parts.path).strip("/").lower() != "proxy":
            return None
    elif scheme in ("http", "https"):
        if (parts.hostname or "").lower() not in _TG_WEB_HOSTS:
            return None
        if parts.path.rstrip("/") != "/proxy":
            return None
    else:
        return None
    values = parse_qs(parts.query).get("secret", [])
    if len(set(values)) != 1:  # missing, or ambiguous (several different values)
        return None
    return _secret_from_value(values[0])


def parse_secret_from_tg_link(url_or_secret: str) -> str | None:
    """The 32-hex secret (lowercase) from a proxy link or a secret string, else ``None``.

    Accepted:

    * ``tg://proxy?...&secret=...`` and ``https://t.me/proxy?...&secret=...``
      (also ``telegram.me`` / ``telegram.dog`` and scheme-less ``t.me/proxy?...``);
    * ``ee<32hex><hex(domain)>`` (fake-TLS) and ``dd<32hex>`` (padded) secrets;
    * a bare 32-hex secret.

    Not accepted: base64url secrets (telemt and this panel use hex only), links with several
    different ``secret`` parameters, or a link to another Telegram host/path. Never raises.
    """
    if not isinstance(url_or_secret, str):
        return None
    text = url_or_secret.strip()
    if not text or len(text) > _MAX_INPUT_LEN:
        return None
    direct = _secret_from_value(text)
    if direct is not None:
        return direct
    return _secret_from_url(text)
