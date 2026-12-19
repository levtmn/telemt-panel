# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""The "Наблюдение" section of the server card and the three POST routes behind its buttons.

Every test goes through the real app (httpx ASGITransport): session, CSRF guard, flash, audit
context, the domain functions of ``node_lifecycle`` and the templates.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import write_tx
from mtpanel.domain import nodes as nodes_domain
from tests.integration.ui_servers_lifecycle.conftest import (
    API_KEY,
    ESCAPED_MARKERS,
    OBSERVE_ACTIONS,
    XSS,
    Ui,
    World,
    assert_no_active_content,
    flash_texts,
    get_node_row,
    lifecycle_audit,
    observe_buttons,
    observe_forms,
    observing_state,
    observing_tone,
    set_node,
    text_of,
)

START_LABEL = "Начать наблюдение"
PAUSE_LABEL = "Приостановить опрос"
RESUME_LABEL = "Возобновить опрос"

#: status -> (state in words, buttons shown); the buttons are POST forms to /observe/<verb>.
CARD = {
    "new": ("не наблюдается", [START_LABEL], ["start"]),
    "active": ("наблюдается", [PAUSE_LABEL], ["pause"]),
    "error": ("наблюдается, нода не отвечает", [PAUSE_LABEL], ["pause"]),
    "paused": ("опрос приостановлен", [RESUME_LABEL], ["resume"]),
    "provisioning": ("идёт установка", [], []),
}


async def card(ui: Ui, node_id: int) -> str:
    response = await ui.get(f"/servers/{node_id}")
    assert response.status_code == 200
    return response.text


async def post(ui: Ui, node_id: int, verb: str, *, csrf: bool = True) -> int:
    return (await ui.post(f"/servers/{node_id}/observe/{verb}", csrf=csrf)).status_code


# --- the card -----------------------------------------------------------------------------------


@pytest.mark.parametrize("status", list(CARD))
async def test_the_card_shows_the_state_and_only_the_buttons_that_make_sense(
    ui: Ui, world: World, status: str
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status=status)
    page = await card(ui, node_id)
    state, labels, verbs = CARD[status]
    assert observing_state(page) == state
    assert observe_forms(page) == [f"/servers/{node_id}/observe/{verb}" for verb in verbs]
    assert list(observe_buttons(page)) == labels
    assert 'id="observing"' in page and ">Наблюдение</h2>" in page
    assert_no_active_content(page)


@pytest.mark.parametrize(
    ("status", "tone"),
    [
        ("new", "secondary"),
        ("active", "success"),
        ("error", "danger"),
        ("paused", "warning"),
        ("provisioning", "info"),
    ],
)
async def test_the_state_badge_has_the_tone_of_the_state(
    ui: Ui, world: World, status: str, tone: str
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status=status)
    assert observing_tone(await card(ui, node_id)) == tone


async def test_a_node_that_vanishes_during_the_action_is_a_404(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The existence check and the write are two transactions: a delete between them is a 404."""
    from mtpanel.domain import node_lifecycle
    from mtpanel.domain.errors import NotFound
    from mtpanel.web.routes import servers

    async def gone(*args: object, **kwargs: object) -> None:
        raise NotFound("Нода не найдена")

    run, *rest = servers._OBSERVE_ACTIONS[node_lifecycle.LifecycleAction.START]
    monkeypatch.setitem(
        servers._OBSERVE_ACTIONS, node_lifecycle.LifecycleAction.START, (gone, *rest)
    )
    assert run is node_lifecycle.start_observing
    response = await ui.post(f"/servers/{world.node_ids['node-1']}/observe/start")
    assert response.status_code == 404
    assert await lifecycle_audit(ui.env) == []


async def test_a_removed_node_shows_no_section_and_no_buttons(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status="removed")
    page = await card(ui, node_id)
    assert observe_forms(page) == []
    assert 'id="observing"' not in page and "Начать наблюдение" not in page
    assert "Выведена из эксплуатации" in text_of(page)


async def test_the_section_explains_that_observation_only_reads(ui: Ui, world: World) -> None:
    text = text_of(await card(ui, world.node_ids["node-1"]))
    assert "Наблюдение только читает данные с сервера" in text
    assert "не создаёт, не меняет и не удаляет пользователей" in text
    assert "ничего не записывает на ноду" in text


async def test_the_state_hint_matches_the_state(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    assert "каждую минуту" in text_of(await card(ui, node_id))  # new: what start will do
    await set_node(ui.env, node_id, status="paused")
    assert "не опрашивает ноду и не шлёт по ней оповещений" in text_of(await card(ui, node_id))
    await set_node(ui.env, node_id, status="error")
    assert "последние опросы не удались" in text_of(await card(ui, node_id))


async def test_every_button_is_a_post_form_with_the_csrf_token(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    for status in ("new", "active", "paused"):
        await set_node(ui.env, node_id, status=status)
        page = await card(ui, node_id)
        forms = [
            part.split("</form>")[0] for part in page.split("<form")[1:] if "/observe/" in part
        ]
        assert len(forms) == 1
        form = forms[0]
        assert 'method="post"' in form
        assert f'name="csrf_token" value="{ui.csrf}"' in form
        assert "<button" in form and 'type="submit"' in form
    assert 'href="/servers/' + str(node_id) + "/observe" not in page  # never a plain link


async def test_the_pause_button_asks_for_confirmation_but_works_without_script(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status="active")
    page = await card(ui, node_id)
    assert 'data-confirm="Приостановить опрос сервера?' in page
    assert "<script" not in page.split('id="observing"')[1].split("</section>")[0]


# --- start / pause / resume -----------------------------------------------------------------


async def test_start_activates_the_node_and_flashes(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}/observe/start")
    assert response.status_code == 303 and response.headers["location"] == f"/servers/{node_id}"
    node = await get_node_row(ui.env, node_id)
    assert (node.status, node.mode, node.paused_at) == ("active", "observe", None)
    assert node.updated_at == ui.env.clock.now()
    page = (await ui.follow(response)).text
    assert flash_texts(page) == [
        "Наблюдение за сервером «node-1» начато. Панель только читает данные с ноды "
        "и ничего на ней не меняет."
    ]
    assert observing_state(page) == "наблюдается"
    assert observe_buttons(page) == [PAUSE_LABEL]
    (entry,) = await lifecycle_audit(ui.env)
    assert entry.action == "node.observe_start"
    assert entry.actor.startswith("admin:") and (entry.entity_type, entry.entity_id) == (
        "node",
        node_id,
    )
    assert json.loads(entry.diff_json or "") == {"status": {"from": "new", "to": "active"}}
    # the other node was not touched
    assert (await get_node_row(ui.env, world.node_ids["node-2"])).status == "new"


async def test_start_works_without_an_api_key(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    assert (await get_node_row(ui.env, node_id)).api_auth_enc is None
    assert await post(ui, node_id, "start") == 303
    assert (await get_node_row(ui.env, node_id)).status == "active"


async def test_pause_stops_polling_and_says_what_stops(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status="active")
    response = await ui.post(f"/servers/{node_id}/observe/pause")
    assert response.status_code == 303
    node = await get_node_row(ui.env, node_id)
    assert (node.status, node.paused_at) == ("paused", ui.env.clock.now())
    page = (await ui.follow(response)).text
    (message,) = flash_texts(page)
    assert message == (
        "Опрос сервера «node-1» приостановлен: панель его не опрашивает и не шлёт по нему "
        "оповещений. Сам сервер продолжает работать."
    )
    assert observing_state(page) == "опрос приостановлен"
    assert observe_buttons(page) == [RESUME_LABEL]
    (entry,) = await lifecycle_audit(ui.env)
    assert entry.action == "node.observe_pause"
    assert "только опрос и оповещения" in (entry.summary or "")


async def test_pause_of_a_failing_node(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status="error", fast_fail_streak=7)
    assert await post(ui, node_id, "pause") == 303
    assert (await get_node_row(ui.env, node_id)).status == "paused"


async def test_resume_reactivates_and_clears_the_failure_state(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(
        ui.env,
        node_id,
        status="paused",
        paused_at=ui.env.clock.now() - 100,
        fast_fail_streak=9,
        last_poll_error="timeout",
    )
    response = await ui.post(f"/servers/{node_id}/observe/resume")
    assert response.status_code == 303
    node = await get_node_row(ui.env, node_id)
    assert (node.status, node.paused_at, node.fast_fail_streak, node.last_poll_error) == (
        "active",
        None,
        0,
        None,
    )
    page = (await ui.follow(response)).text
    assert flash_texts(page) == ["Опрос сервера «node-1» возобновлён."]
    assert observing_state(page) == "наблюдается"
    (entry,) = await lifecycle_audit(ui.env)
    assert entry.action == "node.observe_resume"


async def test_a_full_round_trip_through_the_buttons(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    seen: list[tuple[str, str | None]] = []
    for verb in ("start", "pause", "resume", "pause", "resume"):
        ui.env.clock.advance(60)
        assert await post(ui, node_id, verb) == 303
        seen.append((verb, observing_state(await card(ui, node_id))))
    assert seen == [
        ("start", "наблюдается"),
        ("pause", "опрос приостановлен"),
        ("resume", "наблюдается"),
        ("pause", "опрос приостановлен"),
        ("resume", "наблюдается"),
    ]
    assert [row.action for row in await lifecycle_audit(ui.env)] == [
        "node.observe_start",
        "node.observe_pause",
        "node.observe_resume",
        "node.observe_pause",
        "node.observe_resume",
    ]


# --- idempotence and races ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "verb", "message"),
    [
        ("active", "start", "Сервер «node-1» уже наблюдается: ничего не изменилось."),
        ("error", "start", "Сервер «node-1» уже наблюдается: ничего не изменилось."),
        ("paused", "pause", "Опрос сервера «node-1» уже приостановлен: ничего не изменилось."),
        ("active", "resume", "Опрос сервера «node-1» не был приостановлен: ничего не изменилось."),
    ],
)
async def test_a_repeated_action_is_a_friendly_no_op(
    ui: Ui, world: World, status: str, verb: str, message: str
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status=status)
    response = await ui.post(f"/servers/{node_id}/observe/{verb}")
    assert response.status_code == 303
    page = (await ui.follow(response)).text
    assert flash_texts(page) == [message]
    assert 'class="alert alert-info alert-dismissible"' in page
    assert (await get_node_row(ui.env, node_id)).status == status
    assert await lifecycle_audit(ui.env) == []


async def test_two_simultaneous_starts_change_the_node_once(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    responses = await asyncio.gather(
        *(ui.post(f"/servers/{node_id}/observe/start") for _ in range(6))
    )
    assert [r.status_code for r in responses] == [303] * 6
    assert len(await lifecycle_audit(ui.env)) == 1
    assert (await get_node_row(ui.env, node_id)).status == "active"
    page = (await ui.get(f"/servers/{node_id}")).text
    texts = flash_texts(page)
    assert sum("начато" in text for text in texts) == 1
    assert sum("уже наблюдается" in text for text in texts) == len(texts) - 1


# --- forbidden transitions ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "verb", "message"),
    [
        (
            "new",
            "pause",
            "Не удалось приостановить опрос сервера «node-1»: нода ещё не наблюдается: "
            "сначала начните наблюдение.",
        ),
        (
            "new",
            "resume",
            "Не удалось возобновить опрос сервера «node-1»: нода ещё не наблюдается: "
            "сначала начните наблюдение.",
        ),
        (
            "provisioning",
            "start",
            "Не удалось начать наблюдение за сервером «node-1»: идёт установка ноды: "
            "дождитесь её окончания.",
        ),
        (
            "provisioning",
            "pause",
            "Не удалось приостановить опрос сервера «node-1»: идёт установка ноды: "
            "дождитесь её окончания.",
        ),
        (
            "provisioning",
            "resume",
            "Не удалось возобновить опрос сервера «node-1»: идёт установка ноды: "
            "дождитесь её окончания.",
        ),
        (
            "removed",
            "start",
            "Не удалось начать наблюдение за сервером «node-1»: нода удалена из реестра.",
        ),
        (
            "removed",
            "pause",
            "Не удалось приостановить опрос сервера «node-1»: нода удалена из реестра.",
        ),
        (
            "removed",
            "resume",
            "Не удалось возобновить опрос сервера «node-1»: нода удалена из реестра.",
        ),
    ],
)
async def test_a_forbidden_transition_is_a_409_with_a_friendly_message(
    ui: Ui, world: World, status: str, verb: str, message: str
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status=status)
    response = await ui.post(f"/servers/{node_id}/observe/{verb}")
    assert response.status_code == 409
    page = response.text
    assert flash_texts(page) == [message]
    assert 'class="alert alert-danger alert-dismissible"' in page
    assert "Traceback" not in page and "Conflict" not in page
    assert "Сервер node-1" in text_of(page)  # the card itself is shown, with the current state
    node = await get_node_row(ui.env, node_id)
    assert node.status == status and node.paused_at is None
    assert await lifecycle_audit(ui.env) == []
    # the refusal does not stay behind as a flash for the next page
    assert flash_texts((await ui.get(f"/servers/{node_id}")).text) == []


async def test_the_409_card_of_a_live_node_still_offers_the_right_button(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}/observe/pause")  # a new node cannot be paused
    assert response.status_code == 409
    assert observe_buttons(response.text) == [START_LABEL]


@pytest.mark.parametrize("column", [{"api_port": 0}, {"awg_ip": "not-an-address"}])
async def test_start_without_a_usable_api_address_is_refused(
    ui: Ui, world: World, column: dict[str, object]
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, **column)
    response = await ui.post(f"/servers/{node_id}/observe/start")
    assert response.status_code == 409
    (message,) = flash_texts(response.text)
    assert message.startswith("Не удалось начать наблюдение за сервером «node-1»: у ноды не задан")
    assert (await get_node_row(ui.env, node_id)).status == "new"
    assert await lifecycle_audit(ui.env) == []


# --- CSRF, authentication, ids --------------------------------------------------------------


@pytest.mark.parametrize("verb", OBSERVE_ACTIONS)
async def test_a_post_without_the_csrf_token_is_rejected(ui: Ui, world: World, verb: str) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status="active" if verb != "resume" else "paused")
    before = await get_node_row(ui.env, node_id)
    response = await ui.post(f"/servers/{node_id}/observe/{verb}", csrf=False)
    assert response.status_code == 403
    after = await get_node_row(ui.env, node_id)
    assert (after.status, after.updated_at, after.paused_at) == (
        before.status,
        before.updated_at,
        before.paused_at,
    )
    assert await lifecycle_audit(ui.env) == []


@pytest.mark.parametrize("verb", OBSERVE_ACTIONS)
@pytest.mark.parametrize("token", ["", "wrong", "x" * 43])
async def test_a_post_with_a_wrong_csrf_token_is_rejected(
    ui: Ui, world: World, verb: str, token: str
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.client.post(
        f"/servers/{node_id}/observe/{verb}", data={"csrf_token": token}
    )
    assert response.status_code == 403
    assert (await get_node_row(ui.env, node_id)).status == "new"
    assert await lifecycle_audit(ui.env) == []


@pytest.mark.parametrize("verb", OBSERVE_ACTIONS)
async def test_the_csrf_token_of_another_session_is_rejected(
    ui: Ui, world: World, verb: str
) -> None:
    other_token = "t" * 43
    assert other_token != ui.csrf
    response = await ui.client.post(
        f"/servers/{world.node_ids['node-1']}/observe/{verb}", data={"csrf_token": other_token}
    )
    assert response.status_code == 403


@pytest.mark.parametrize("verb", OBSERVE_ACTIONS)
async def test_the_header_token_is_accepted_like_the_form_field(
    ui: Ui, world: World, verb: str
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.client.post(
        f"/servers/{node_id}/observe/{verb}", headers={"X-CSRF-Token": ui.csrf}
    )
    assert response.status_code in (303, 409)  # the guard let it through


@pytest.mark.parametrize("verb", OBSERVE_ACTIONS)
async def test_without_a_session_the_routes_redirect_to_the_login(
    ui: Ui, world: World, verb: str
) -> None:
    node_id = world.node_ids["node-1"]
    async with ui.env.client() as anonymous:
        response = await anonymous.post(f"/servers/{node_id}/observe/{verb}", data={})
    assert response.status_code in (303, 401)
    assert response.headers.get("location", "/login").startswith("/login")
    assert (await get_node_row(ui.env, node_id)).status == "new"
    assert await lifecycle_audit(ui.env) == []


@pytest.mark.parametrize("verb", OBSERVE_ACTIONS)
@pytest.mark.parametrize(
    "node_id", ["9999", "0", "abc", "-1", "1.5", "9" * 30, "1%20", "١", "1;DROP", "%00"]
)
async def test_an_unknown_or_malformed_id_is_a_404(
    ui: Ui, world: World, verb: str, node_id: str
) -> None:
    response = await ui.post(f"/servers/{node_id}/observe/{verb}")
    assert response.status_code == 404
    assert "Traceback" not in response.text
    assert await lifecycle_audit(ui.env) == []


@pytest.mark.parametrize("verb", OBSERVE_ACTIONS)
async def test_the_routes_accept_only_post(ui: Ui, world: World, verb: str) -> None:
    node_id = world.node_ids["node-1"]
    for method in ("GET", "PUT", "DELETE", "PATCH"):
        response = await ui.client.request(method, f"/servers/{node_id}/observe/{verb}")
        assert response.status_code == 405, method
    assert (await get_node_row(ui.env, node_id)).status == "new"


async def test_an_unknown_verb_is_a_404(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    for verb in ("stop", "managed", "remove", "START", ""):
        response = await ui.post(f"/servers/{node_id}/observe/{verb}")
        assert response.status_code in (404, 405), verb
    assert (await get_node_row(ui.env, node_id)).status == "new"


async def test_a_posted_status_or_mode_in_the_body_is_ignored(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(
        f"/servers/{node_id}/observe/start",
        {"status": "removed", "mode": "managed", "paused_at": "1", "node_id": "999"},
    )
    assert response.status_code == 303
    node = await get_node_row(ui.env, node_id)
    assert (node.status, node.mode, node.paused_at) == ("active", "observe", None)
    assert (await get_node_row(ui.env, world.node_ids["node-2"])).status == "new"


# --- hostile names, secrets -----------------------------------------------------------------


async def test_a_hostile_node_name_is_escaped_on_the_card_and_in_the_flash(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, name=XSS)
    page = await card(ui, node_id)
    for marker in ESCAPED_MARKERS:
        assert marker not in page
    for verb in ("start", "pause", "resume"):
        response = await ui.post(f"/servers/{node_id}/observe/{verb}")
        page = response.text if response.status_code == 409 else (await ui.follow(response)).text
        for marker in ESCAPED_MARKERS:
            assert marker not in page, (verb, marker)
        assert "&lt;script&gt;" in page or "&#34;" in page
        assert_no_active_content(page)
    # and the refusal flash (409 path) with the same hostile name
    await set_node(ui.env, node_id, status="removed")
    response = await ui.post(f"/servers/{node_id}/observe/start")
    assert response.status_code == 409
    for marker in ESCAPED_MARKERS:
        assert marker not in response.text
    (message,) = flash_texts(response.text)
    assert XSS in message  # decoded back from the escaped HTML: the text is shown, not run


async def test_no_secret_reaches_a_page_a_flash_or_the_audit_log(
    ui: Ui, world: World, box: SecretBox
) -> None:
    node_id = world.node_ids["node-1"]
    async with write_tx(ui.env.sm) as session:
        await nodes_domain.set_api_auth(session, node_id, API_KEY, box=box, actor="cli")
    await set_node(ui.env, node_id, last_poll_error="401 " + API_KEY)
    pages = []
    for verb in ("start", "pause", "resume"):
        response = await ui.post(f"/servers/{node_id}/observe/{verb}")
        pages.append(
            response.text if response.status_code == 409 else (await ui.follow(response)).text
        )
    pages.append(await card(ui, node_id))
    blob = "\n".join(pages) + "\n".join(
        f"{row.summary}|{row.diff_json}" for row in await lifecycle_audit(ui.env)
    )
    assert API_KEY not in blob
    assert "fake-node-api-key" not in blob
    assert "Bearer" not in blob
    assert len(await lifecycle_audit(ui.env)) == 3
