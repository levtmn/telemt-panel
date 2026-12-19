"""The dead-man ping: tell an external watchdog that the worker is alive (design 9.5, item 3).

The admin may store the ping URL of a healthchecks-compatible service in the setting
``monitoring.deadman_url`` (``mtpanel notify set-deadman-url``). Every five minutes
:class:`DeadmanLoop` sends one ``GET``:

* ``<url>`` while every *critical* loop has beaten within its allowance;
* ``<url>/fail`` (the healthchecks.io convention) when at least one critical loop is stale, so the
  service raises the alarm at once instead of after its grace period.

If the setting is absent the loop does nothing; it still reports progress, so the worker's loop
table stays uniform. If the worker is dead or wedged it sends nothing, and the service raises the
alarm on the missing ping: that is the whole point of a dead man's switch.

Where the URL is stored
-----------------------
Design 11.5 lists ``deadman_url`` among the AES-GCM encrypted secrets (the URL carries the check's
token: whoever knows it can keep the check green). ``mtpanel notify set-deadman-url`` therefore
seals it into ``settings.value_enc`` (``SecretBox`` context ``settings:monitoring.deadman_url``).
The loop also accepts a plain JSON string in ``value_json`` (what a hand-written setting or a later
settings screen may produce); ``value_enc`` wins when both exist. The master key is loaded lazily,
and only when an encrypted value is found, so a worker without a deadman URL never touches it.

SSRF surface
------------
The URL is typed by the admin and requested by the control VM, which sits next to the cloud
metadata server and the AmneziaWG network of the nodes. :func:`validate_deadman_url` therefore
accepts only ``https`` URLs without credentials, with a real public DNS name (at least two labels,
an alphabetic top-level domain that is not a reserved/internal one) or a *global* IP literal, and
refuses everything else: loopback, private, link-local, CGNAT, multicast and reserved addresses
(IPv4, IPv6, IPv4-mapped, NAT64, 6to4), numeric spellings that ``inet_aton`` would read as an
address (``2130706433``, ``0x7f.1``), ``localhost``/``.internal``/``.local`` names, whitespace,
control characters, backslashes, non-ASCII characters, fragments and ports out of range. The check
runs when the URL is stored **and** on every ping (the database could be edited by other means).
Before connecting, a DNS name is resolved and the ping is skipped if any answer is not public
(best effort: the HTTP client resolves again, so a DNS-rebinding attacker with control of the
zone is not stopped; that attacker would also need the admin to type their URL). The request is a
plain ``GET`` with a 10 s timeout, redirects are **not** followed (a 3xx counts as a failure) and
the response body is never read: only the status line matters.

Secrets
-------
The URL is never logged, never put into an exception message and never shown by the CLI (only the
host is). A failed ping is counted and logged as the exception *class* or the HTTP status. The
``httpx`` logger would print the URL of every request at INFO, so the first ping attaches a filter
that blanks the path of URLs in its records (idempotent, like the Telegram channel's).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Final
from urllib.parse import urlsplit, urlunsplit

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.db.engine import assert_not_in_write_tx, read_session
from mtpanel.db.models import Setting
from mtpanel.timeutil import Clock
from mtpanel.worker.hostinfo import TRANSIENT_DB_ERRORS
from mtpanel.worker.notify import secret_context
from mtpanel.worker.state import WorkerState

__all__ = [
    "DEADMAN_PERIOD_S",
    "DEADMAN_URL_KEY",
    "LOOP_DEADMAN",
    "MAX_URL_CHARS",
    "PING_TIMEOUT_S",
    "DeadmanLoop",
    "DeadmanUrlError",
    "default_client_factory",
    "default_resolver",
    "fail_url",
    "is_public_ip",
    "url_host",
    "validate_deadman_url",
]

log = logging.getLogger(__name__)

#: Name of the loop in the worker's heartbeats.
LOOP_DEADMAN: Final = "deadman"

#: ``settings`` key of the ping URL.
DEADMAN_URL_KEY: Final = "monitoring.deadman_url"

#: Seconds between pings (design 9.5: every 5 minutes).
DEADMAN_PERIOD_S: Final = 300

#: Per-operation timeout of the ping (connect, read, write, pool), seconds.
PING_TIMEOUT_S: Final = 10.0

#: Hard cap for one whole ping including DNS (the per-operation timeouts add up).
_PING_DEADLINE_S: Final = 30.0

#: The longest URL accepted (healthchecks URLs are ~60 characters).
MAX_URL_CHARS: Final = 2048

_MAX_HOST_CHARS: Final = 253

#: Whitespace and control characters (C0, DEL, C1), the backslash (some parsers treat it as ``/``)
#: and everything outside ASCII (internationalised names must be given as punycode).
_FORBIDDEN_CHARS_RE: Final = re.compile(r"[\x00-\x20\x7f-\x9f\\]|[^\x00-\x7f]")
_LABEL_RE: Final = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
#: Names that never designate a public service (RFC 6761/6762/8375 and common private suffixes).
_NON_PUBLIC_TLDS: Final = frozenset(
    {
        "localhost",
        "local",
        "localdomain",
        "internal",
        "intranet",
        "private",
        "lan",
        "home",
        "corp",
        "test",
        "invalid",
        "example",
        "onion",
        "arpa",
        "alt",
    }
)
#: IPv4 special-purpose ranges (IANA registry) and everything else that is not a public unicast
#: address. An explicit list instead of ``ipaddress``'s ``is_global``: the stdlib's answers
#: changed between 3.12 patch releases, and this is a security boundary.
_BLOCKED_V4_NETS: Final = tuple(
    ipaddress.IPv4Network(net)
    for net in (
        "0.0.0.0/8",  # "this network", the unspecified address
        "10.0.0.0/8",  # private
        "100.64.0.0/10",  # carrier-grade NAT
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local, the cloud metadata server
        "172.16.0.0/12",  # private
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # documentation
        "192.88.99.0/24",  # 6to4 relay anycast
        "192.168.0.0/16",  # private
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # documentation
        "203.0.113.0/24",  # documentation
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, the broadcast address
    )
)
#: Only global unicast IPv6 (``2000::/3``) is acceptable, minus the special-purpose ranges in it
#: (everything that embeds an IPv4 address lies outside ``2000::/3`` and is refused with it).
_GLOBAL_UNICAST_V6: Final = ipaddress.IPv6Network("2000::/3")
_BLOCKED_V6_NETS: Final = tuple(
    ipaddress.IPv6Network(net)
    for net in (
        "2001::/23",  # IETF protocol assignments (Teredo, benchmarking, ORCHID, ...)
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4: embeds an IPv4 address
        "3fff::/20",  # documentation
    )
)
Resolver = Callable[[str, int], Awaitable[Sequence[str]]]
ClientFactory = Callable[[], httpx.AsyncClient]


class DeadmanUrlError(ValueError):
    """The URL is not acceptable. The message names the rule, never the URL."""


# ---------------------------------------------------------------------------------------------
# Validation (pure)
# ---------------------------------------------------------------------------------------------


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for a public unicast address; False for everything private, special or embedding IPv4.

    IPv4 is refused when it falls in one of :data:`_BLOCKED_V4_NETS`. IPv6 is accepted only inside
    global unicast ``2000::/3`` and outside the special-purpose ranges there. That alone refuses
    the IPv4-mapped (``::ffff:0:0/96``) and NAT64 (``64:ff9b::/96``) forms, which would reach an
    IPv4 host, as well as loopback, link-local, unique-local and multicast addresses.
    """
    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in _BLOCKED_V4_NETS)
    return ip in _GLOBAL_UNICAST_V6 and not any(ip in net for net in _BLOCKED_V6_NETS)


def _check_hostname(host: str) -> None:
    if len(host) > _MAX_HOST_CHARS:
        raise DeadmanUrlError("the host name is too long")
    labels = host.split(".")
    if len(labels) < 2:
        raise DeadmanUrlError("the host must be a public DNS name with at least two labels")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise DeadmanUrlError("the host is not a valid DNS name")
    tld = labels[-1]
    # A real top-level domain is letters only (or punycode ``xn--...``); this also rules out every
    # numeric spelling that ``inet_aton`` accepts (``127.1``, ``0x7f.0.0.1``, ``1.0x7f``). The
    # labels were checked above, so ``tld`` holds only ``a-z``, digits and hyphens.
    if not (tld.startswith("xn--") or (tld.isalpha() and len(tld) >= 2)):
        raise DeadmanUrlError("the top-level domain of the host must be alphabetic")
    if tld in _NON_PUBLIC_TLDS:
        raise DeadmanUrlError("the host is a reserved or internal name")


def validate_deadman_url(raw: object) -> str:
    """The canonical form of a dead-man URL, or :class:`DeadmanUrlError` (see the module docstring).

    The result has a lower-case scheme (always ``https``) and host, no fragment, and otherwise the
    path and query exactly as given.
    """
    if not isinstance(raw, str) or not raw:
        raise DeadmanUrlError("the URL is empty")
    if len(raw) > MAX_URL_CHARS:
        raise DeadmanUrlError("the URL is too long")
    if _FORBIDDEN_CHARS_RE.search(raw):
        raise DeadmanUrlError("the URL contains whitespace, control, backslash or non-ASCII chars")
    if "#" in raw:
        raise DeadmanUrlError("the URL must not contain a fragment")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise DeadmanUrlError("the URL is malformed") from None
    if parts.scheme != "https":
        raise DeadmanUrlError("only https:// URLs are accepted")
    if parts.hostname is None:
        raise DeadmanUrlError("the URL has no host")
    if "@" in parts.netloc:
        raise DeadmanUrlError("the URL must not contain credentials")
    if port == 0:
        raise DeadmanUrlError("the port is out of range")
    host = parts.hostname
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        _check_hostname(host)
        shown_host = host
    else:
        if not is_public_ip(address):
            raise DeadmanUrlError("the host is not a public address")
        shown_host = f"[{host}]" if address.version == 6 else host
    netloc = shown_host if port is None else f"{shown_host}:{port}"
    if parts.netloc.lower() != netloc:  # e.g. an empty port ("host:") or a zone id in an IPv6 host
        raise DeadmanUrlError("the host part of the URL is malformed")
    return urlunsplit(("https", netloc, parts.path, parts.query, ""))


def url_host(url: str) -> str:
    """The host of a *validated* URL (never the path, query or port): what the CLI may show."""
    host = urlsplit(url).hostname
    if host is None:
        raise DeadmanUrlError("the URL has no host")
    return host


def fail_url(url: str) -> str:
    """``<url>/fail`` for a validated URL: ``/fail`` is appended to the path, the query is kept."""
    parts = urlsplit(url)
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path.rstrip("/") + "/fail", parts.query, "")
    )


# ---------------------------------------------------------------------------------------------
# I/O seams
# ---------------------------------------------------------------------------------------------


async def default_resolver(host: str, port: int) -> Sequence[str]:
    """The addresses ``host`` resolves to (``OSError`` when it does not)."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def default_client_factory() -> httpx.AsyncClient:
    """A client for one ping: 10 s timeouts, no redirects, no proxy/netrc from the environment."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(PING_TIMEOUT_S), follow_redirects=False, trust_env=False
    )


_URL_IN_TEXT_RE: Final = re.compile(r"(?P<head>https?://[^/?\s\"']+)[/?][^\s\"']*")


class _BlankUrlPaths(logging.Filter):
    """Replaces the path of every URL in an ``httpx`` log record: it carries the check's token."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            record.msg, record.args = "[log record could not be rendered]", None
            return True
        record.msg, record.args = _URL_IN_TEXT_RE.sub(r"\g<head>/[REDACTED]", message), None
        return True


def _protect_httpx_logs() -> None:
    logger = logging.getLogger("httpx")
    if not any(isinstance(f, _BlankUrlPaths) for f in logger.filters):
        logger.addFilter(_BlankUrlPaths())


# ---------------------------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------------------------


class DeadmanLoop:
    """Pings the dead-man URL once per :meth:`step` (the worker's driver calls it every 5 minutes).

    ``allowances_s`` maps the *critical* loops to the longest heartbeat silence that is still
    healthy (the runtime passes its allowance table); without it the table of
    :mod:`mtpanel.worker.runtime` is used. A loop that has not beaten yet is tolerated for one
    allowance after this object was created (the same rule as the worker's watchdog), so a
    restarting worker does not report ``/fail`` while its pollers are still starting.

    Counters for tests and ``STATUS=``-style diagnostics: ``ok_pings``, ``fail_pings`` (a
    ``/fail`` that the service accepted), ``errors`` (anything else that went wrong, including a
    stored URL that no longer validates) and ``last_outcome`` (a short word, never the URL).
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        state: WorkerState,
        clock: Clock,
        *,
        interval_s: float = DEADMAN_PERIOD_S,
        client_factory: ClientFactory = default_client_factory,
        secret_box: SecretBox | None = None,
        resolver: Resolver = default_resolver,
        allowances_s: Mapping[str, int] | None = None,
    ) -> None:
        if interval_s <= 0:
            raise ValueError("interval_s must be positive")
        if allowances_s is None:
            from mtpanel.worker.runtime import ALLOWANCES_S, CRITICAL_LOOPS

            allowances_s = {name: ALLOWANCES_S[name] for name in CRITICAL_LOOPS}
        self._sm = sessionmaker
        self._state = state
        self._clock = clock
        self.interval_s = interval_s
        self._client_factory = client_factory
        self._box = secret_box
        self._resolver = resolver
        self._allowances = dict(allowances_s)
        self._started_at = clock.now()
        self.ok_pings = 0
        self.fail_pings = 0
        self.errors = 0
        self.last_outcome: str | None = None

    # -- the stored URL -----------------------------------------------------------------------

    def _secret_box(self) -> SecretBox:
        if self._box is None:
            self._box = SecretBox(load_master_key())
        return self._box

    async def _load_url(self) -> str | None:
        """The stored URL (decrypted), or ``None`` when none is set or it cannot be read."""
        async with read_session(self._sm) as session:
            result = await session.execute(
                select(Setting.value_enc, Setting.value_json).where(Setting.key == DEADMAN_URL_KEY)
            )
            row = result.first()
        if row is None:
            self.last_outcome = "not_configured"
            return None
        blob, text = row
        if blob is not None:
            try:
                return self._secret_box().open_str(blob, secret_context(DEADMAN_URL_KEY))
            except CryptoError:
                # No detail on purpose (see SenderLoop._decrypt): the log is not the place for it.
                log.error("cannot decrypt %s; the dead-man ping is disabled", DEADMAN_URL_KEY)
                self._fail("undecryptable")
                return None
        if text is None:
            self.last_outcome = "not_configured"
            return None
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            log.error("%s is not valid JSON; the dead-man ping is disabled", DEADMAN_URL_KEY)
            self._fail("invalid_setting")
            return None
        if value is None or value == "":
            self.last_outcome = "not_configured"
            return None
        if not isinstance(value, str):
            log.error("%s is not a string; the dead-man ping is disabled", DEADMAN_URL_KEY)
            self._fail("invalid_setting")
            return None
        return value

    def _fail(self, outcome: str) -> None:
        self.errors += 1
        self.last_outcome = outcome

    # -- what the heartbeats say --------------------------------------------------------------

    def stale_loops(self, now: int) -> list[str]:
        """The critical loops whose heartbeat is older than their allowance (sorted)."""
        stale = self._state.stale_loops(now, self._allowances)
        return [
            name
            for name in stale
            if name in self._state.heartbeats or now - self._started_at > self._allowances[name]
        ]

    # -- one cycle ----------------------------------------------------------------------------

    async def step(self) -> bool:
        """One cycle. ``False`` only when the database was busy (the driver backs off).

        Every other outcome, a failed ping included, is counted and returned as ``True``: a dead
        or unreachable watchdog service must never make the worker look unhealthy.
        """
        assert_not_in_write_tx("the dead-man ping")
        try:
            raw = await self._load_url()
        except TRANSIENT_DB_ERRORS as exc:
            log.warning("deadman: database busy (%s); retrying later", type(exc).__name__)
            return False
        if raw is None:
            return True
        try:
            url = validate_deadman_url(raw)
        except DeadmanUrlError as exc:
            log.error("the stored dead-man URL is not acceptable (%s); not pinging", exc)
            self._fail("invalid_url")
            return True
        stale = self.stale_loops(self._clock.now())
        if stale:
            log.warning("deadman: stale loops (%s); sending /fail", ", ".join(stale))
        await self._ping(fail_url(url) if stale else url, failing=bool(stale))
        return True

    async def _ping(self, target: str, *, failing: bool) -> None:
        _protect_httpx_logs()
        try:
            async with asyncio.timeout(_PING_DEADLINE_S):
                await self._check_resolution(target)
                async with (
                    self._client_factory() as client,
                    client.stream("GET", target) as response,
                ):
                    status = response.status_code  # the body is never read
        except asyncio.CancelledError:
            raise
        except DeadmanUrlError as exc:
            log.warning("deadman: ping skipped (%s)", exc)
            self._fail("blocked")
            return
        except Exception as exc:
            # Class name only: the text of an httpx error carries the URL (and with it the token).
            log.warning("deadman: ping failed (%s)", type(exc).__name__)
            self._fail("error")
            return
        if 200 <= status < 300:
            if failing:
                self.fail_pings += 1
                self.last_outcome = "fail_sent"
            else:
                self.ok_pings += 1
                self.last_outcome = "ok"
            return
        log.warning("deadman: the service answered HTTP %d", status)
        self._fail(f"http_{status}")

    async def _check_resolution(self, target: str) -> None:
        """Refuse a DNS name that resolves to a non-public address (IP literals were validated)."""
        parts = urlsplit(target)
        host = parts.hostname
        if host is None:
            raise DeadmanUrlError("the URL has no host")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            return
        addresses = await self._resolver(host, parts.port or 443)
        if not addresses:
            raise DeadmanUrlError("the host did not resolve")
        for text in addresses:
            try:
                address = ipaddress.ip_address(text.partition("%")[0])
            except ValueError:
                raise DeadmanUrlError("the host resolved to an unreadable address") from None
            if not is_public_ip(address):
                raise DeadmanUrlError("the host resolves to a non-public address")
