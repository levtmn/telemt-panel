# ruff: noqa: PT018  (``assert x is not None and x.y`` is the narrowing idiom used throughout)
"""``web/forms.py``, ``web/nav.py``, ``web/flash.py`` and the Jinja filters/macros."""

from __future__ import annotations

from datetime import date

import pytest
from starlette.requests import Request

from mtpanel.web.flash import MAX_PER_SESSION, MAX_SESSIONS, MAX_TEXT, FlashStore
from mtpanel.web.forms import (
    FormErrors,
    field_bool,
    field_date,
    field_int,
    field_str,
    safe_next,
)
from mtpanel.web.nav import NavItem
from mtpanel.web.templating import _nav_links, get_env, request_target, url_with

# --- safe_next (open redirect) ------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "/",
        "/users",
        "/users/42/edit",
        "/users?q=ivan&page=2",
        "/users?next=/x",
        "/a%20b",
        "/%2F/evil.example",  # an encoded slash is just a path character
        "/path#fragment",
    ],
)
def test_safe_next_keeps_same_site_paths(value: str) -> None:
    assert safe_next(value) == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "users",
        "//evil.example",
        "//evil.example/path",
        "///evil.example",
        "https://evil.example",
        "http://evil.example/",
        "javascript:alert(1)",
        "data:text/html,x",
        "/\\evil.example",
        "\\\\evil.example",
        "/\tevil.example",  # browsers strip tabs/newlines: "/\t/evil" -> "//evil"
        "/\t/evil.example",
        "/\n/evil.example",
        "/\r\nSet-Cookie: x=1",
        "/ evil",
        "/path\x00",
        "/é",
        "/login",
        "/login?next=/x",
        "/logout",
        "/logout/all",
        "/" + "a" * 2048,
        "@evil.example",
        "/@evil.example\\@x",
    ],
)
def test_safe_next_rejects_everything_else(value: str | None) -> None:
    assert safe_next(value) == "/"
    assert safe_next(value, default="/home") == "/home"


def test_safe_next_login_prefix_lookalikes_are_fine() -> None:
    assert safe_next("/loginfo") == "/loginfo"
    assert safe_next("/logout-report") == "/logout-report"


# --- field helpers ------------------------------------------------------------------------------


def test_field_str() -> None:
    errors = FormErrors()
    assert field_str({"a": "  x  "}, "a", errors, label="Имя") == "x"
    assert not errors
    assert field_str({}, "a", errors, label="Имя") == ""
    assert errors.get("a") == "Поле «Имя» обязательно."
    errors2 = FormErrors()
    assert field_str({"a": "   "}, "a", errors2, label="Имя", required=False) == ""
    assert not errors2
    assert field_str({"a": "x" * 11}, "a", errors2, label="Имя", max_len=10)
    assert "не более 10" in (errors2.get("a") or "")


def test_field_int() -> None:
    errors = FormErrors()
    assert field_int({"n": " 42 "}, "n", errors, label="N") == 42
    assert field_int({"n": "-7"}, "n", errors, label="N") == -7
    assert field_int({"n": "+7"}, "n", errors, label="N") == 7
    assert not errors
    for bad in ("4.2", "abc", "1e3", "٤٢", "--1", "+", "-", "0x10"):
        e = FormErrors()
        assert field_int({"n": bad}, "n", e, label="N") is None, bad
        assert "целое число" in (e.get("n") or "")
    e = FormErrors()
    assert field_int({}, "n", e, label="N") is None and e.get("n")
    e = FormErrors()
    assert field_int({}, "n", e, label="N", required=False) is None and not e
    e = FormErrors()
    assert field_int({"n": "5"}, "n", e, label="N", minimum=10) is None
    assert "не меньше 10" in (e.get("n") or "")
    e = FormErrors()
    assert field_int({"n": "50"}, "n", e, label="N", maximum=10) is None
    assert "не больше 10" in (e.get("n") or "")
    e = FormErrors()
    assert field_int({"n": "10"}, "n", e, label="N", minimum=10, maximum=10) == 10 and not e


def test_field_int_survives_absurdly_long_numbers() -> None:
    """``int()`` raises ValueError beyond 4300 digits (leading zeros count): that was a 500."""
    for raw in ("9" * 5000, "-" + "9" * 5000, "1" * 19, "9" * 4301):
        e = FormErrors()
        assert field_int({"n": raw}, "n", e, label="N") is None, raw[:10]
        assert "слишком большое" in (e.get("n") or "")
    # padding with zeros is harmless as long as the number itself is small
    for raw, expected in (("0" * 5000 + "1", 1), ("-" + "0" * 5000 + "7", -7), ("+0007", 7)):
        e = FormErrors()
        assert field_int({"n": raw}, "n", e, label="N") == expected and not e
    e = FormErrors()
    assert field_int({"n": "0" * 5000}, "n", e, label="N") == 0 and not e
    e = FormErrors()
    assert field_int({"n": "-0"}, "n", e, label="N") == 0 and not e
    e = FormErrors()
    assert field_int({"n": "9" * 18}, "n", e, label="N") == 10**18 - 1 and not e
    e = FormErrors()
    assert field_int({"n": "9" * 5000}, "n", e, label="N", maximum=10) is None
    assert "слишком большое" in (e.get("n") or "")


def test_field_bool() -> None:
    assert [field_bool({"x": v}, "x") for v in ("1", "on", "TRUE", "yes", " 1 ")] == [True] * 5
    assert [field_bool({"x": v}, "x") for v in ("", "0", "off", "false", "no", "2")] == [False] * 6
    assert field_bool({}, "x") is False


def test_field_date() -> None:
    errors = FormErrors()
    assert field_date({"d": "2026-10-06"}, "d", errors, label="Срок") == date(2026, 10, 6)
    assert not errors
    for bad in (
        "06.10.2026",
        "2026-13-01",
        "2026-02-30",
        "20261006",
        "2026-1-6",
        "٢٠٢٦-١٠-٠٦",
        "x",
        "2026-W40-3",  # ten characters; date.fromisoformat() alone accepts ISO week dates
        "2026-10-6 ",  # (stripped) but too short
        "2026/10/06",
        "2026-10-06T",
    ):
        e = FormErrors()
        assert field_date({"d": bad}, "d", e, label="Срок") is None, bad
        assert "ГГГГ-ММ-ДД" in (e.get("d") or "")
    e = FormErrors()
    assert field_date({}, "d", e, label="Срок") is None and e.get("d")
    e = FormErrors()
    assert field_date({}, "d", e, label="Срок", required=False) is None and not e


def test_form_errors_keeps_the_first_message_per_field() -> None:
    errors = FormErrors()
    assert not errors
    errors.add("a", "first")
    errors.add("a", "second")
    assert errors.get("a") == "first" and errors.get("b") is None and errors
    only_general = FormErrors(general=["boom"])
    assert only_general


# --- NavItem ------------------------------------------------------------------------------------


def test_nav_item_validation() -> None:
    item = NavItem("Пользователи", "/users", order=10, icon="👥")
    assert (item.label_ru, item.href, item.order, item.icon) == ("Пользователи", "/users", 10, "👥")
    assert NavItem("X", "/x").order == 100 and NavItem("X", "/x").icon is None
    for href in ("users", "//evil.example", "https://x", ""):
        with pytest.raises(ValueError, match="href"):
            NavItem("X", href)
    with pytest.raises(ValueError, match="label_ru"):
        NavItem("  ", "/x")
    with pytest.raises(AttributeError):
        item.href = "/other"  # type: ignore[misc]  # frozen


# --- flash store --------------------------------------------------------------------------------


def test_flash_store_pop_is_one_shot_and_per_session() -> None:
    store = FlashStore()
    store.add("s1", "success", "готово")
    store.add("s1", "danger", "ошибка")
    store.add("s2", "info", "другое")
    assert [(f.level, f.text) for f in store.pop("s1")] == [
        ("success", "готово"),
        ("danger", "ошибка"),
    ]
    assert store.pop("s1") == []
    assert [f.text for f in store.pop("s2")] == ["другое"]
    assert store.pop("nobody") == []


def test_flash_store_is_bounded_and_sanitises_levels() -> None:
    store = FlashStore()
    for i in range(MAX_PER_SESSION + 5):
        store.add("s", "info", f"m{i}")
    popped = store.pop("s")
    assert len(popped) == MAX_PER_SESSION and popped[-1].text == f"m{MAX_PER_SESSION + 4}"
    for i in range(MAX_SESSIONS + 10):
        store.add(f"k{i}", "info", "x")
    assert len(store) == MAX_SESSIONS
    assert store.pop("k0") == [] and store.pop(f"k{MAX_SESSIONS + 9}")  # the oldest were evicted
    store.add("t", "<script>", "x" * (MAX_TEXT + 100))  # type: ignore[arg-type]
    only = store.pop("t")[0]
    assert only.level == "info" and len(only.text) == MAX_TEXT
    store.add("d", "info", "x")
    store.discard("d")
    assert store.pop("d") == []


# --- Jinja filters and url_with -----------------------------------------------------------------


def render(template: str, **ctx: object) -> str:
    return get_env().from_string(template).render(**ctx)


def test_filters_render_russian_formats() -> None:
    assert render("{{ ts|dt_msk }}", ts=1_800_000_000) == "15.01.2027 11:00 МСК"
    assert render("{{ ts|expiry_ru }}", ts=None) == "бессрочно"
    assert render("{{ d|date_ru }}", d=date(2026, 10, 5)) == "5 октября 2026"
    assert (
        render(
            "{{ 150050|money }}",
        )
        == "1\xa0500,50\xa0₽"
    )
    assert render("{{ n|bytes_ru }}", n=1536) == "1,5\xa0КБ"
    assert render("{{ n }} {{ n|plural('день', 'дня', 'дней') }}", n=3) == "3 дня"
    assert render("{{ n|count_ru('день', 'дня', 'дней') }}", n=11) == "11 дней"
    assert render("{{ x|days_left(now) }}", x=1_800_000_000, now=1_799_900_000)


@pytest.mark.parametrize("flt", ["dt_msk", "date_ru", "money", "bytes_ru", "plural", "count_ru"])
def test_filters_tolerate_none(flt: str) -> None:
    args = "('a', 'b', 'c')" if flt in {"plural", "count_ru"} else ""
    assert render("{{ x|" + flt + args + " }}", x=None) == "—"


def test_url_with_replaces_adds_and_removes_query_parameters() -> None:
    def request(query: str) -> Request:
        return Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/users",
                "query_string": query.encode(),
                "headers": [],
            }
        )

    assert url_with(request("q=ivan&page=2"), page=3) == "/users?q=ivan&page=3"
    assert url_with(request("q=ivan&page=2"), page=None) == "/users?q=ivan"
    assert url_with(request("q=ivan"), page=1, sort="name") == "/users?q=ivan&page=1&sort=name"
    assert url_with(request(""), q="") == "/users"
    assert url_with(request("q=a%26b"), page=2) == "/users?q=a%26b&page=2"


@pytest.mark.parametrize(
    "host", [None, "panel.example.com", "evil.example/zzz?", "a b", "x@y/foo#", "[::1"]
)
def test_urls_are_built_from_the_scope_never_from_the_host_header(host: str | None) -> None:
    """``request.url`` follows the Host header (or, without it, the unix socket path of uvicorn)."""
    headers = [] if host is None else [(b"host", host.encode())]
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/users/a b",
            "query_string": b"q=x&page=2",
            "headers": headers,
            "server": ("/run/mtpanel-web/web.sock", None),
        }
    )
    assert url_with(request, page=3) == "/users/a%20b?q=x&page=3"
    assert request_target(request) == "/users/a%20b?q=x&page=2"


def test_a_decoded_question_mark_in_the_path_stays_in_the_path() -> None:
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/files/a?b#c",  # the decoded form of /files/a%3Fb%23c
            "query_string": b"",
            "headers": [(b"host", b"panel.example.com")],
        }
    )
    assert request_target(request) == "/files/a%3Fb%23c"
    assert url_with(request, page=2) == "/files/a%3Fb%23c?page=2"


def test_the_sidebar_marks_the_active_entry() -> None:
    """A "/" entry used to be active everywhere (every path starts with "/")."""
    from types import SimpleNamespace

    items = (
        NavItem("Главная", "/", order=0),
        NavItem("Пользователи", "/users", order=10),
        NavItem("Пользователи 2", "/users2", order=20),
    )

    def active(path: str) -> list[str]:
        request = Request(
            {
                "type": "http",
                "method": "GET",
                "path": path,
                "query_string": b"",
                "headers": [],
                "app": SimpleNamespace(state=SimpleNamespace(nav=items)),
            }
        )
        return [link.href for link in _nav_links(request) if link.active]

    assert active("/") == ["/"]
    assert active("/users") == ["/users"]
    assert active("/users/42/edit") == ["/users"]
    assert active("/users2") == ["/users2"]  # a longer name is not "inside" /users
    assert active("/account/password") == []


def test_macros_render_and_escape(  # the pagination/field/badge macros
) -> None:
    env = get_env()
    template = env.from_string(
        '{% from "_macros.html" import field, status_badge, pagination, csrf_input, select_field %}'
        "{{ field('a', 'Метка', value=v, error=e, required=True) }}"
        "{{ status_badge(s) }}"
        "{{ csrf_input(t) }}"
        "{{ select_field('k', 'K', [(1, 'one'), (2, 'two')], value=2) }}"
    )
    html = template.render(v='"><script>x</script>', e="<b>bad</b>", s="<i>weird</i>", t='"x')
    assert "<script>" not in html and "<b>" not in html and "<i>" not in html
    assert "&lt;script&gt;" in html and "&#34;&gt;" in html
    assert 'class="form-control is-invalid"' in html and 'aria-invalid="true"' in html
    assert "text-bg-secondary" in html
    assert '<option value="2" selected>two</option>' in html
    assert 'name="csrf_token" value="&#34;x"' in html
    badge = env.from_string(
        '{% from "_macros.html" import status_badge %}{{ status_badge("expired") }}'
    )
    assert "text-bg-danger" in badge.render() and "Истёк" in badge.render()


def test_pagination_macro() -> None:
    template = get_env().from_string(
        '{% from "_macros.html" import pagination %}{{ pagination(request, page, pages) }}'
    )
    request = Request(
        {"type": "http", "method": "GET", "path": "/users", "query_string": b"q=x", "headers": []}
    )
    assert template.render(request=request, page=1, pages=1).strip() == ""
    html = template.render(request=request, page=5, pages=20)
    assert 'href="/users?q=x&amp;page=4"' in html and 'href="/users?q=x&amp;page=6"' in html
    assert 'aria-current="page"' in html and "…" in html
    assert 'href="/users?q=x&amp;page=20"' in html and 'href="/users?q=x&amp;page=1"' in html
    first = template.render(request=request, page=1, pages=3)
    assert "page-item disabled" in first
