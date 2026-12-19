# ruff: noqa: PT018  (``assert x is not None and x.y`` is the narrowing idiom used throughout)
"""Template lint (design 11.2): the CSP forbids inline script/style, so templates must not use them.

``lint_template`` is run over *every* ``*.html`` under ``web/templates``, including pages that other
work packages add later, and is itself tested against bad samples so the check cannot rot into a
no-op. Forbidden:

* the ``safe`` filter (also ``{% filter safe %}``) and ``Markup`` / ``markupsafe``: user data must
  stay escaped;
* ``autoescape false`` (any spelling);
* ``<script>`` without ``src`` (inline script), ``<style>`` blocks, ``style=`` attributes (CSP
  ``style-src 'self'`` blocks them);
* ``on*=`` event-handler attributes, ``hx-on`` / ``data-hx-on`` (they evaluate code);
* ``javascript:`` URLs, ``js:`` prefixed ``hx-vals``/``hx-headers``/``hx-vars`` (eval).
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from mtpanel.web.templating import STATIC_DIR, TEMPLATES_DIR, get_env

_JINJA_BLOCK_RE = re.compile(r"\{#.*?#\}|\{%.*?%\}|\{\{.*?\}\}", re.DOTALL)
_SAFE_FILTER_RE = re.compile(r"\|\s*safe\b|\{%-?\s*filter\s+safe\b|\bmarkupsafe\b|\bMarkup\s*\(")
_AUTOESCAPE_OFF_RE = re.compile(
    r"\{%-?\s*autoescape\s+(false|off|0|none)\b|autoescape\s*=\s*false", re.IGNORECASE
)
_EVENT_ATTR_RE = re.compile(r"on[a-z]+")
_EVAL_ATTRS = frozenset({"hx-vals", "hx-headers", "hx-vars"})


class _TagScanner(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        names = {name.lower(): (value or "") for name, value in attrs}
        if tag == "script" and "src" not in names:
            self.problems.append("inline <script> (no src)")
        if tag == "style":
            self.problems.append("<style> block")
        for name, value in names.items():
            if _EVENT_ATTR_RE.fullmatch(name):
                self.problems.append(f"event handler attribute {name}=")
            if name == "style":
                self.problems.append("style= attribute")
            if name.startswith(("hx-on", "data-hx-on")):
                self.problems.append(f"{name} (hx-on evaluates code)")
            if name in _EVAL_ATTRS and value.strip().lower().startswith("js:"):
                self.problems.append(f"{name}='js:...' (eval)")
            if name in {"href", "src", "action", "formaction", "hx-get", "hx-post"} and (
                value.strip().lower().replace("\t", "").startswith("javascript:")
            ):
                self.problems.append(f"javascript: URL in {name}")

    handle_startendtag = handle_starttag


def lint_template(text: str) -> list[str]:
    """Problems found in one template source (empty list = clean)."""
    problems: list[str] = []
    if _SAFE_FILTER_RE.search(text):
        problems.append("|safe / Markup")
    if _AUTOESCAPE_OFF_RE.search(text):
        problems.append("autoescape off")
    # Jinja constructs are removed first: ``{% if only %}`` inside a tag must not look like an
    # attribute, and ``{{ x|safe }}`` was already caught on the raw text above.
    scanner = _TagScanner()
    scanner.feed(_JINJA_BLOCK_RE.sub(" ", text))
    scanner.close()
    problems.extend(scanner.problems)
    return problems


def all_templates() -> list[Path]:
    return sorted(TEMPLATES_DIR.rglob("*.html"))


# --- the real templates -------------------------------------------------------------------------


def test_the_expected_base_templates_exist() -> None:
    names = {p.name for p in all_templates()}
    assert {"base.html", "login.html", "error.html", "_macros.html"} <= names


@pytest.mark.parametrize("path", all_templates(), ids=lambda p: str(p.relative_to(TEMPLATES_DIR)))
def test_template_is_clean(path: Path) -> None:
    assert lint_template(path.read_text(encoding="utf-8")) == [], path.name


@pytest.mark.parametrize("path", all_templates(), ids=lambda p: str(p.relative_to(TEMPLATES_DIR)))
def test_template_compiles(path: Path) -> None:
    get_env().get_template(str(path.relative_to(TEMPLATES_DIR)))


def test_autoescape_is_on_for_the_shared_environment() -> None:
    env = get_env()
    assert env.autoescape is True
    assert env.from_string("{{ x }}").render(x="<script>alert(1)</script>") == (
        "&lt;script&gt;alert(1)&lt;/script&gt;"
    )
    assert env.from_string("{{ x }}").render(x="\"'&") == "&#34;&#39;&amp;"


def test_base_template_has_the_prescribed_htmx_config_and_no_inline_code() -> None:
    base = (TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
    meta = (
        '<meta name="htmx-config" content=\'{"includeIndicatorStyles":false,"allowEval":false,'
        '"allowScriptTags":false,"historyCacheSize":0,"refreshOnHistoryMiss":true}\'>'
    )
    assert meta in base
    assert 'name="csrf-token"' in base
    assert "hx-headers" in base and "X-CSRF-Token" in base
    scripts = re.findall(r"<script\b[^>]*>", base)
    assert scripts and all("src=" in tag for tag in scripts)
    assert "<style" not in base


def test_static_scripts_do_not_evaluate_strings() -> None:
    for name in ("app.js", "theme.js"):
        code = (STATIC_DIR / name).read_text(encoding="utf-8")
        assert not re.search(r"\beval\s*\(|new\s+Function\b|\binnerHTML\b|document\.write", code), (
            name
        )
        assert not re.search(r"https?://", code), f"{name} must not reference other origins"


# --- the lint itself: it must fail on bad templates ---------------------------------------------

BAD = {
    "safe filter": "<p>{{ user.name|safe }}</p>",
    "safe filter with spaces": "<p>{{ user.name | safe }}</p>",
    "safe filter block": "{% filter safe %}<b>x</b>{% endfilter %}",
    "markup": "{{ Markup(x) }}",
    "autoescape false": "{% autoescape false %}{{ x }}{% endautoescape %}",
    "autoescape false uppercase": "{%- autoescape False %}x{% endautoescape %}",
    "inline script": "<script>alert(1)</script>",
    "inline script with type": '<script type="text/javascript">x()</script>',
    "inline json script": '<script type="application/json">{}</script>',
    "style block": "<style>body{color:red}</style>",
    "style attribute": '<div style="width: 40%">x</div>',
    "onclick": '<button onclick="go()">x</button>',
    "onclick uppercase": '<button ONCLICK="go()">x</button>',
    "onload on body": '<body onload="x()">',
    "onerror img": '<img src="x" onerror="x()">',
    "onsubmit": '<form onsubmit="return false">',
    "hx-on": '<button hx-on:click="alert(1)">x</button>',
    "hx-on colons": '<button hx-on::after-request="x()">x</button>',
    "data-hx-on": '<button data-hx-on:click="x()">x</button>',
    "hx-vals js": "<button hx-post=\"/x\" hx-vals='js:{a: 1}'>x</button>",
    "javascript url": '<a href="javascript:alert(1)">x</a>',
    "javascript url with tab": '<a href="java\tscript:alert(1)">x</a>',
    "self closing event": '<img src="x" onerror="x()"/>',
}


@pytest.mark.parametrize("sample", BAD.values(), ids=BAD.keys())
def test_lint_flags_bad_template(sample: str) -> None:
    assert lint_template(sample), sample


GOOD = {
    "plain": "<p>{{ user.name }}</p>",
    "script with src": '<script src="/static/app.js" defer></script>',
    "data attributes": '<div data-online="1" data-confirm="Sure?">x</div>',
    "tojson in attribute": "<body hx-headers='{{ {\"X-CSRF-Token\": t}|tojson }}'>",
    "jinja word in tag": "<input {% if only %}disabled{% endif %}>",
    "text mentioning on": "<p>Включить onboarding: on=1</p>",
    "plain hx attributes": '<button hx-post="/x" hx-target="#y" hx-confirm="Точно?">x</button>',
    "class named style": '<div class="style-guide">x</div>',
    "comment with safe": "{# never use |safe here #}<p>x</p>",
}


@pytest.mark.parametrize("sample", GOOD.values(), ids=GOOD.keys())
def test_lint_accepts_good_template(sample: str) -> None:
    result = lint_template(sample)
    # the Jinja comment sample mentions |safe on purpose; the raw-text rule is deliberately strict
    if sample.startswith("{#"):
        assert result == ["|safe / Markup"]
    else:
        assert result == [], sample
