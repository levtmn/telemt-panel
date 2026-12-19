"""``ru_blocked`` in message templates: validation, preview, rendering, no claim of "works"."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from mtpanel.channels import render as render_mod
from mtpanel.channels.render import (
    TemplateSource,
    load_default,
    render,
    render_source,
    sample_context,
)
from mtpanel.domain import entry_points as eps
from mtpanel.domain import notify_config as nc
from mtpanel.domain.outbox import _masked_context
from mtpanel.domain.user_notices import USER_TEMPLATE_KEYS, user_context
from mtpanel.links import build_links
from tests.unit.test_domain_support import SECRET_A

HEADING = "Могут не работать из России:"

#: A custom template that prints the separator before the first marked link.
SEPARATED = (
    "Здравствуйте, {{ name }}!{{ '\n' }}"
    "{% for l in links %}"
    "{% if l.ru_blocked and (loop.first or not loop.previtem.ru_blocked) %}"
    "{{ '\n' }}" + HEADING + "{{ '\n' }}"
    "{% endif %}"
    "{{ l.label }}: {{ l.url }}{{ '\n' }}"
    "{% endfor %}"
)

USER_KEYS = sorted(USER_TEMPLATE_KEYS)


class _Ep:
    def __init__(self, label: str, host: str, *, blocked: bool) -> None:
        self.label, self.host, self.port = label, host, 443
        self.tls_domain, self.ru_blocked = "www.example.com", blocked


def _links(*marks: bool) -> list[dict[str, object]]:
    entries = [_Ep(f"L{i}", f"h{i}.example.com", blocked=m) for i, m in enumerate(marks, start=1)]
    return eps.template_links(build_links(SECRET_A, entries))


# --- validation ----------------------------------------------------------------------------------


@pytest.mark.parametrize("key", USER_KEYS)
def test_validation_accepts_the_new_link_field(key: str) -> None:
    body = (
        "Привет! {% for l in links %}{{ l.label }}{% if l.ru_blocked %} (нет){% endif %}"
        "{% endfor %}"
    )
    assert nc.validate_template_text(key, "email", "Ссылки", body) == []
    assert nc.validate_template_text(key, "email", "Ссылки", SEPARATED) == []
    bracket = "Привет! {% for l in links %}{{ l['ru_blocked'] }}{% endfor %}"
    assert nc.validate_template_text(key, "email", "Ссылки", bracket) == []


def test_other_link_fields_are_still_refused_and_the_message_names_the_new_one() -> None:
    problems = nc.validate_template_text(
        "user.reminder", "email", "S", "Привет! {% for l in links %}{{ l.items }}{% endfor %}"
    )
    assert problems, "an unknown link field must stay refused"
    assert any("label, url, https_url и ru_blocked" in p for p in problems)


def test_the_sample_context_has_one_marked_and_one_unmarked_link() -> None:
    for key in (None, *USER_KEYS):
        links = sample_context(key)["links"]
        assert [link["ru_blocked"] for link in links] == [False, True]
        assert set(links[0]) == {"label", "url", "https_url", "ru_blocked"}


def test_the_variable_help_documents_the_field() -> None:
    helps = {v.name: v.help for v in nc.template_variables("user.reminder")}
    assert "ru_blocked" in helps["links"]


# --- preview and rendering -----------------------------------------------------------------------


def test_the_preview_shows_the_separator_once_before_the_marked_link() -> None:
    preview = nc.build_preview("user.reminder", "email", "Ссылки", SEPARATED)
    assert preview.ok, preview.problems
    assert preview.body is not None
    assert preview.body.count(HEADING) == 1
    lines = [line for line in preview.body.splitlines() if line]
    assert lines[0].startswith("Здравствуйте")
    assert lines[1].startswith("Основной:")
    assert lines[2] == HEADING
    assert lines[3].startswith("Прямая:")


@pytest.mark.parametrize(
    ("marks", "separator"),
    [
        ((), False),
        ((False, False), False),
        ((False, True), True),
        ((True, True), True),
        ((False, False, True, True), True),
    ],
)
def test_the_separator_appears_only_when_a_marked_link_exists(
    marks: tuple[bool, ...], separator: bool
) -> None:
    source = TemplateSource(body=SEPARATED, subject="Ссылки")
    _, body = render_source(source, "email", {"name": "Иван", "links": _links(*marks)})
    assert (HEADING in body) is separator
    assert body.count(HEADING) == (1 if separator else 0)
    if separator:
        before, after = body.split(HEADING)
        assert before.count("tg://proxy") == marks.index(True)
        assert after.count("tg://proxy") == marks.count(True)


@pytest.mark.parametrize(
    "key", [k for k in USER_KEYS if k not in ("user.welcome", "user.announcement")]
)
@pytest.mark.parametrize("marks", [(), (False,), (False, True), (True, True)])
def test_default_user_templates_render_with_and_without_marked_links(
    key: str, marks: tuple[bool, ...]
) -> None:
    context = user_context(
        username="ivan",
        display_name="Иван",
        expires_at=1_800_000_000,
        now=1_799_000_000,
        plan_name="Платный",
        admin_contact="@admin",
        amount_minor=30000,
    )
    context["links"] = _links(*marks)
    if key == "user.link_code":
        context.update(code="123456", ttl_minutes=15)
    subject, body = render(key, "email", context)
    assert subject
    assert body.strip()
    # the defaults never print the links (secrets do not go into reminders), so no mark leaks in
    assert "tg://" not in body
    assert HEADING not in body


def test_the_masked_context_keeps_the_mark_and_hides_the_urls() -> None:
    masked = _masked_context({"name": "Иван", "links": _links(False, True)})
    assert [entry["ru_blocked"] for entry in masked["links"]] == [False, True]
    assert all(
        "tg://" not in str(entry) and SECRET_A not in str(entry) for entry in masked["links"]
    )


# --- nothing says that a link works -------------------------------------------------------------

#: Words that would claim a link works ("работает", "рабочие"...); "не работает" is the hint.
_CLAIM = re.compile(r"рабоч|работа(ет|ют)", re.IGNORECASE)
_ALLOWED = (
    "если ссылка не работает",
    "не работает из россии",
    "не работают из россии",
    "через которые работает ваш прокси",  # the owner's announcement: about servers, not a link
)


def _claims(text: str) -> list[str]:
    lowered = text.lower()
    for phrase in _ALLOWED:
        lowered = lowered.replace(phrase, "")
    return _CLAIM.findall(lowered)


def test_no_packaged_template_claims_that_a_link_works() -> None:
    folder = Path(render_mod.__file__).resolve().parents[1] / "notify_templates"
    texts = {path.name: path.read_text(encoding="utf-8") for path in folder.glob("*.j2")}
    assert texts
    assert {name: _claims(text) for name, text in texts.items() if _claims(text)} == {}
    for key in USER_KEYS:
        source = load_default(key)
        assert _claims(source.body) == []


def test_the_bot_and_the_user_side_texts_do_not_claim_it() -> None:
    from mtpanel.bot import user_side

    for name, value in vars(user_side).items():
        if name.startswith("TEXT_") and isinstance(value, str):
            assert _claims(value) == [], name
    assert user_side.TEXT_LINKS_FOOTER == (
        "Добавьте все ссылки в список прокси и поставьте галочку «Автопереключение прокси», "
        "чтобы всегда оставаться на связи."
    )
    assert eps.RU_BLOCKED_HEADING == HEADING


def test_the_user_page_and_the_entry_point_screens_do_not_claim_it() -> None:
    root = Path(render_mod.__file__).resolve().parents[1] / "web" / "templates"
    for relative in ("users/detail.html", "entry_points/list.html", "entry_points/form.html"):
        text = (root / relative).read_text(encoding="utf-8")
        # the Russian "заработает" in the probe help is about a future feature, not a link
        text = text.replace("заработает", "")
        assert _claims(text) == [], relative
