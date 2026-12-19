"""Secret redaction for logs and stored error texts (design section 11.5).

Three layers:

* :func:`redact_text`: regex scrub of a string. Fail-safe: it errs on the side of redacting too
  much (a 40-hex git sha or a sha256 digest is redacted as well, because a 32+ hex run is
  indistinguishable from a user secret).
* :func:`redact_obj`: same-shape copy of a JSON-like structure with every string scrubbed and the
  *value* of every sensitive key replaced entirely.
* :class:`RedactingFilter`: a ``logging.Filter`` meant for the root *handler*. It renders the
  final message first and scrubs that, so objects whose ``__str__`` contains a secret, ``%(name)s``
  mapping arguments and literal ``%`` characters are all covered; the traceback is rendered,
  scrubbed and the raw ``exc_info`` dropped. It never raises and never drops a record: if
  redaction itself fails, the record is replaced by a fixed placeholder (fail closed).

The same module scrubs ``jobs.log``, ``last_error`` and ``last_poll_error`` before they are stored.

Rules, in the order they are applied (4-6, 10, 11 and 13 are the design 11.5 patterns, the rest
are additions; matching is case-insensitive wherever letters are involved, except the PEM markers):

1. PEM private key blocks (a block without an END line is redacted to the end of the text);
2. ``AGE-SECRET-KEY-1...`` identities;
3. ``$argon2id$...`` password hashes (an addition: they show up in SQL parameter dumps);
4. ``bot<digits>:<token 30+>`` (Telegram tokens inside Bot API URLs, the ``bot`` prefix is kept);
5. ``<8-10 digits>:<token 35+>`` (bare Telegram tokens);
6. ``secret=<value>`` (``tg://`` links, query strings; the key is kept; a quoted value is left to
   rule 9);
7. ``scheme://user:<password>@host`` (an addition: the password of URL userinfo);
8. ``Cookie:`` / ``Set-Cookie:`` header lines, to the end of the line (an addition);
9. ``<key>[:=]<value>`` for keys ending in secret/password/passwd/passphrase/token/api_auth/
   api_auth_prev/auth_header/private_key/authorization/api_key/master_key/secret_key/access_key/
   cookie/deadman_url (the words of a compound key may be joined by ``_``, ``-`` or nothing:
   ``X-Api-Key``, ``apiKey``). It covers ``repr`` of dicts, JSON and query strings. An addition
   to the design.
   It runs in two passes: *quoted* values before rule 10 (rule 10 would swallow a closing quote
   and unbalance the text; a quoted value ends at the first unescaped quote, a Python string
   prefix such as ``b'..'`` is kept, an unclosed quote runs to the end of the text), *unquoted*
   values after rule 11 (so ``Authorization: Bearer abc`` is removed whole);
10. ``Authorization:<value>[ <value>]`` (header lines; two tokens, so ``Bearer abc`` goes entirely);
11. ``Bearer <value>``;
12. the unquoted pass of rule 9;
13. ``(ee|dd)?<32+ hex>`` (user secrets, ``ee``-prefixed link secrets, in any case);
14. ``input_value=...`` in a pydantic validation error whose field-name line names a sensitive key
    (the echoed input of a rejected ``api_auth`` or ``password``).

Deviations from the literal design patterns, all in the safe direction or purely mechanical:
the ``Authorization:`` and ``Bearer`` patterns only skip *horizontal* whitespace (so a header at
the end of a line cannot swallow the first word of the next line of a traceback); the bare token
accepts 35 *or more* token characters; rules 6, 10 and 11 are case-insensitive. Rules never
re-match an already redacted ``[REDACTED]`` value, so ``redact_text(redact_text(x)) ==
redact_text(x)``.

Known limits (see the tests): a secret that is not hex and appears with no key next to it (the
tuple form ``('password', 'x')``, a bare token in prose) cannot be recognised; an unquoted
``key=value`` value is redacted only up to its first delimiter.
"""

from __future__ import annotations

import logging
import re
import traceback
from collections.abc import Mapping
from typing import Any

__all__ = [
    "REDACTED",
    "RedactingFilter",
    "is_sensitive_key",
    "redact_obj",
    "redact_text",
]

REDACTED = "[REDACTED]"
_CYCLE = "[CYCLE]"
_TRUNCATED = "[TRUNCATED]"
_FILTER_FAILURE_MESSAGE = "[log record could not be redacted and was suppressed]"
_MAX_DEPTH = 64

# Do not match a value that is already ``[REDACTED]`` (keeps every rule idempotent), but do match
# ``[REDACTED]`` immediately followed by more value characters, so a literal marker in front of a
# secret cannot hide it.
_NOT_REDACTED_YET = r"(?!\[REDACTED\](?:[\s&,;)}\]'\"]|\Z))"
_HSPACE = r"[^\S\r\n]"  # whitespace except line breaks

_SENSITIVE_KEY_STEMS = (
    "secret",
    "password",
    "passwd",
    "passphrase",
    "token",
    "api_auth",
    "api_auth_prev",
    "auth_header",
    "private_key",
    "authorization",
    "api_key",
    "master_key",
    "secret_key",
    "access_key",
    "cookie",
    "deadman_url",  # a dead-man-switch ping URL carries its token in the path (design 11.5)
)
# In text, the words of a compound stem may be joined by ``_``, ``-`` or nothing (``api_key``,
# ``X-Api-Key``, ``apiKey``); the matching is case-insensitive.
_STEM_ALTERNATION = "|".join(
    stem.replace("_", "[_-]?") for stem in sorted(_SENSITIVE_KEY_STEMS, key=len, reverse=True)
)

# Cheap pre-check for the two key/value passes (the expensive rules): without any sensitive stem
# in the text they cannot match, and almost no log line contains one.
_STEM_HINT_RE = re.compile(_STEM_ALTERNATION, re.IGNORECASE)

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----"
    r"(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----|.*\Z)",
    re.DOTALL,
)
_AGE_RE = re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]+", re.IGNORECASE)
_BOT_URL_RE = re.compile(r"(bot)\d+:[A-Za-z0-9_-]{30,}", re.IGNORECASE)
_BARE_TOKEN_RE = re.compile(r"\d{8,10}:[A-Za-z0-9_-]{35,}")
# ``secret=<value>``; a *quoted* value (``secret='a b&c'``) is left to the quoted key/value rule,
# which knows where the quote ends.
_SECRET_PARAM_RE = re.compile(
    rf"(secret=){_NOT_REDACTED_YET}(?![bBuUrR]{{0,2}}['\"])[^&\s]+", re.IGNORECASE
)
# argon2 password hashes (``admin_users.password_hash``) turn up in SQL parameter dumps.
_ARGON2_RE = re.compile(r"\$argon2(?:id|i|d)\$[^\s'\"<>]+", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(
    rf"(Authorization:{_HSPACE}*){_NOT_REDACTED_YET}\S+(?:{_HSPACE}+\S+)?", re.IGNORECASE
)
_BEARER_RE = re.compile(rf"(Bearer{_HSPACE}+){_NOT_REDACTED_YET}\S+", re.IGNORECASE)
_KEY_PREFIX = (
    r"(?<![A-Za-z0-9_])"
    r"(?P<key>[A-Za-z0-9_]*(?:" + _STEM_ALTERNATION + r"))"
    rf"(?P<sep>[\"']?{_HSPACE}*[:=]{_HSPACE}*)"
)
# A Python string prefix (``b'..'`` from the repr of bytes, ``u'..'``, ``r".."``) before a quote.
_STR_PREFIX = r"[bBuUrR]{0,2}"
# A quoted value runs to the matching *unescaped* quote (``'it\'s'``, JSON ``"a\"b"``). An unclosed
# quote (a truncated message) swallows the rest of the text: fail safe.
_DQ_BODY = r'(?:[^"\\]|\\[\s\S])*(?:"|\\?\Z)'
_SQ_BODY = r"(?:[^'\\]|\\[\s\S])*(?:'|\\?\Z)"
# Quoted values (``{'password': 'x y'}``, JSON) are handled *before* the Authorization/Bearer
# rules, which would otherwise swallow the closing quote and unbalance the text; unquoted values
# (``token=abc``) *after* them, so that ``Authorization: Bearer abc`` is still removed as a whole.
_KEY_QUOTED_VALUE_RE = re.compile(
    _KEY_PREFIX
    + rf"(?P<pfx>{_STR_PREFIX})"
    + rf'(?:(?P<dq>"{_NOT_REDACTED_YET}{_DQ_BODY})|(?P<sq>\'{_NOT_REDACTED_YET}{_SQ_BODY}))',
    re.IGNORECASE,
)
_KEY_BARE_VALUE_RE = re.compile(
    _KEY_PREFIX + rf"(?P<bare>{_NOT_REDACTED_YET}(?!{_STR_PREFIX}['\"])[^\s,;&)}}\]'\"]+)",
    re.IGNORECASE,
)
# ``Cookie:`` / ``Set-Cookie:`` header lines: the whole value up to the end of the line.
_COOKIE_HEADER_RE = re.compile(
    rf"((?:Set-)?Cookie:{_HSPACE}*){_NOT_REDACTED_YET}\S[^\r\n]*", re.IGNORECASE
)
# ``scheme://user:password@host``: the password part of URL userinfo.
_URL_USERINFO_RE = re.compile(rf"(?<=://)([^/\s:@]*:){_NOT_REDACTED_YET}[^/\s@]+(?=@)")
_HEX_SECRET_RE = re.compile(r"(?:ee|dd)?[0-9a-f]{32,}", re.IGNORECASE)
# pydantic v2 validation errors name the field on a line of its own and echo the offending input
# on the indented lines below it:
#     api_auth
#       Input should ... [type=..., input_value='x', input_type=str]
_VALIDATION_LOC_RE = re.compile(rf"[ \t]*[\w.\[\]-]*(?:{_STEM_ALTERNATION})[ \t]*", re.IGNORECASE)
_INPUT_VALUE = "input_value="
_INPUT_TYPE = ", input_type="


def _key_value_repl(m: re.Match[str]) -> str:
    groups = m.groupdict()
    prefix = groups.get("pfx") or ""
    if groups.get("dq") is not None:
        value = f'{prefix}"{REDACTED}"'
    elif groups.get("sq") is not None:
        value = f"{prefix}'{REDACTED}'"
    else:
        value = REDACTED
    return m["key"] + m["sep"] + value


def _hide_input_values(line: str) -> str:
    """Replace every ``input_value=<...>`` on one line by ``input_value=[REDACTED]``.

    The value runs up to the next ``, input_type=``, or to the end of the line when there is none
    (fail safe). Plain ``str.find`` scanning: one pass, so a hostile line made of thousands of
    ``input_value=`` cannot make it quadratic.
    """
    parts: list[str] = []
    pos = 0
    while (found := line.find(_INPUT_VALUE, pos)) >= 0:
        start = found + len(_INPUT_VALUE)
        end = line.find(_INPUT_TYPE, start)
        if end < 0:
            end = len(line)
        parts.append(line[pos:start])
        parts.append(REDACTED)
        pos = end
    parts.append(line[pos:])
    return "".join(parts)


def _redact_validation_inputs(s: str) -> str:
    """Hide ``input_value=...`` under a pydantic error location that names a sensitive field."""
    if _INPUT_VALUE not in s:
        return s
    lines = s.split("\n")
    sensitive_field = False
    for i, line in enumerate(lines):
        if _VALIDATION_LOC_RE.fullmatch(line):
            sensitive_field = True
        elif line[:1] in (" ", "\t"):
            if sensitive_field:
                lines[i] = _hide_input_values(line)
        else:
            sensitive_field = False
    return "\n".join(lines)


def redact_text(s: str) -> str:
    """Return ``s`` with every secret-looking substring replaced by ``[REDACTED]``."""
    s = _PEM_RE.sub(REDACTED, s)
    s = _AGE_RE.sub(REDACTED, s)
    s = _ARGON2_RE.sub(REDACTED, s)
    s = _BOT_URL_RE.sub(rf"\1{REDACTED}", s)
    s = _BARE_TOKEN_RE.sub(REDACTED, s)
    s = _SECRET_PARAM_RE.sub(rf"\1{REDACTED}", s)
    s = _URL_USERINFO_RE.sub(rf"\1{REDACTED}", s)
    s = _COOKIE_HEADER_RE.sub(rf"\1{REDACTED}", s)
    has_sensitive_key = _STEM_HINT_RE.search(s) is not None
    if has_sensitive_key:
        s = _KEY_QUOTED_VALUE_RE.sub(_key_value_repl, s)
    s = _AUTH_HEADER_RE.sub(rf"\1{REDACTED}", s)
    s = _BEARER_RE.sub(rf"\1{REDACTED}", s)
    if has_sensitive_key:
        s = _KEY_BARE_VALUE_RE.sub(_key_value_repl, s)
    s = _HEX_SECRET_RE.sub(REDACTED, s)
    return _redact_validation_inputs(s)


def is_sensitive_key(key: object) -> bool:
    """True when a mapping key names a secret: its value must be dropped, not just scrubbed.

    The comparison ignores case and punctuation, and matches the *end* of the key, so
    ``bot_token``, ``SMTP-Password`` and ``apiAuth`` are sensitive while ``secret_fp`` and
    ``secret_rotated_at`` (a fingerprint and a timestamp) are not.
    """
    if not isinstance(key, str):
        return False
    compact = re.sub(r"[^a-z0-9]", "", key.lower())
    return any(compact.endswith(stem.replace("_", "")) for stem in _SENSITIVE_KEY_STEMS)


def _redact_bytes(data: bytes) -> bytes:
    # latin-1 maps bytes 1:1 to code points, so the round trip is lossless for untouched data.
    return redact_text(data.decode("latin-1")).encode("latin-1")


def _redact(obj: Any, path: set[int], depth: int) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if obj is None or isinstance(obj, bool | int | float | complex):
        return obj
    if isinstance(obj, bytes):
        return _redact_bytes(obj)
    if isinstance(obj, bytearray):
        return bytearray(_redact_bytes(bytes(obj)))
    if not isinstance(obj, Mapping | list | tuple | set | frozenset):
        return obj
    oid = id(obj)
    if oid in path:
        return _CYCLE
    if depth >= _MAX_DEPTH:
        return _TRUNCATED
    path.add(oid)
    try:
        if isinstance(obj, Mapping):
            out: dict[Any, Any] = {}
            for key, value in obj.items():
                new_key = _redact(key, path, depth + 1)
                new_value = REDACTED if is_sensitive_key(key) else _redact(value, path, depth + 1)
                if isinstance(new_key, str):
                    base, n = new_key, 1
                    while new_key in out:  # two different secrets redacted to the same key
                        n += 1
                        new_key = f"{base}#{n}"
                out[new_key] = new_value
            return out
        items = [_redact(item, path, depth + 1) for item in obj]
        if isinstance(obj, list):
            return items
        if isinstance(obj, tuple):
            if hasattr(obj, "_fields"):  # namedtuple
                named_tuple_type: Any = type(obj)
                return named_tuple_type._make(items)
            return tuple(items)
        return frozenset(items) if isinstance(obj, frozenset) else set(items)
    finally:
        path.discard(oid)


def redact_obj(obj: Any) -> Any:
    """Same-shape copy of ``obj`` that is safe to log or store.

    * strings (and bytes, via latin-1) go through :func:`redact_text`;
    * the value of a sensitive key (see :func:`is_sensitive_key`) is replaced by ``[REDACTED]``
      whatever its type, so ``{"password": None}`` also becomes ``{"password": "[REDACTED]"}``;
    * string keys are scrubbed too (a mapping keyed by secret must not leak them); keys that
      collide after redaction get a ``#n`` suffix instead of overwriting each other;
    * mappings become plain ``dict``, lists/tuples/sets keep their type (namedtuples too);
    * reference cycles become ``"[CYCLE]"`` and nesting deeper than 64 levels ``"[TRUNCATED]"``;
    * any other leaf object (numbers, ``None``, custom objects) is returned unchanged. Objects
      whose ``str()`` may hold a secret must be rendered to text first; :class:`RedactingFilter`
      does that for log records.
    """
    return _redact(obj, set(), 0)


def _safe_str(value: object) -> str:
    try:
        return str(value)
    except Exception:  # an arbitrary __str__ may raise anything
        return "<unprintable object>"


def _safe_repr(value: object) -> str:
    try:
        return repr(value)
    except Exception:
        return "<unprintable object>"


def _render_message(record: logging.LogRecord) -> str:
    try:
        return record.getMessage()
    except Exception:
        # Malformed format string / argument mismatch. logging would print "--- Logging error ---"
        # with the raw message and arguments to stderr, so build a safe text ourselves.
        return f"{_safe_str(record.msg)} [unformatted args: {_safe_repr(record.args)}]"


def _render_exception(exc_info: Any) -> str:
    try:
        text = "".join(traceback.format_exception(*exc_info))
    except Exception:
        text = f"<exception could not be rendered: {_safe_repr(exc_info)}>"
    return text[:-1] if text.endswith("\n") else text


class RedactingFilter(logging.Filter):
    """Scrub secrets from log records; attach it to the root *handler* (not to a logger).

    A filter on a logger only sees records created by that logger; a filter on the handler sees
    everything that reaches it, whichever logger produced it.

    The record is modified in place: ``msg`` becomes the fully formatted, scrubbed message and
    ``args`` is emptied (so a ``%`` inside the scrubbed text is never re-interpreted);
    ``exc_info`` is rendered, scrubbed into ``exc_text`` and cleared, so no formatter can render
    the raw traceback later; ``stack_info`` is scrubbed. The filter never raises and never
    suppresses a record: on an internal failure the record is replaced by a fixed placeholder.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact_text(_render_message(record))
            record.args = ()
            if record.exc_info:
                record.exc_text = redact_text(_render_exception(record.exc_info))
                record.exc_info = None
            elif record.exc_text:
                record.exc_text = redact_text(record.exc_text)
            if record.stack_info:
                record.stack_info = redact_text(record.stack_info)
        except Exception:
            record.msg = _FILTER_FAILURE_MESSAGE
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True
