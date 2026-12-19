"""The Servers screens: list, create, card, edit, the write-only API credential."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

import pytest
from sqlalchemy import update

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node
from mtpanel.domain import entry_points as ep_domain
from mtpanel.domain import nodes as nodes_domain
from tests.integration.ui_catalog.conftest import (
    API_KEY,
    API_KEY_2,
    ESCAPED_MARKERS,
    XSS,
    Ui,
    World,
    assert_field_error,
    assert_no_active_content,
    audit_rows,
    catalog_audit,
    db_node,
    flash_texts,
    form_actions,
    input_value,
    selected_option,
    text_of,
)


def node_form(**overrides: str) -> dict[str, str]:
    data = {
        "name": "node-3",
        "public_ipv4": "8.8.8.8",
        "public_ipv6": "",
        "awg_ip": "10.66.0.13",
        "tls_domain": "c.example.com",
        "listen_port": "443",
        "mirror_listen_port": "8443",
        "api_port": "9091",
        "ssh_port": "22",
        "ssh_user": "mtpanel",
        "layout": "managed",
        "api_auth": "",
        "notes": "",
    }
    data.update(overrides)
    return data


def edit_form(**overrides: str) -> dict[str, str]:
    """The edit form of node-1 as it is seeded (no layout, no credential)."""
    data = node_form(
        name="node-1", public_ipv4="93.184.216.34", awg_ip="10.66.0.11", tls_domain="a.example.com"
    )
    data.pop("layout")
    data.pop("api_auth")
    data.update(overrides)
    return data


async def node_count(ui: Ui) -> int:
    async with read_session(ui.env.sm) as s:
        return len(await nodes_domain.list_nodes(s, include_removed=True))


# --- list ---------------------------------------------------------------------------------------


async def test_list_shows_the_registry(ui: Ui, world: World) -> None:
    response = await ui.get("/servers")
    assert response.status_code == 200
    page = response.text
    text = text_of(page)
    assert "появятся на следующих этапах" not in text  # polling and statistics exist now
    assert "Опрос и статистика работают" in text
    for needle in (
        "node-1",
        "node-2",
        "93.184.216.34",
        "1.1.1.1",
        "AWG 10.66.0.11",
        "прокси 443",
        "зеркало 8443",
        "a.example.com",
        "b.example.com",
        "Новый",
        "Наблюдение",
    ):
        assert needle in text, needle
    assert (
        "Наблюдение: панель только читает состояние сервера и ничего на него не записывает." in text
    )
    assert (
        "Режим наблюдения: изменения сохраняются в панели и пока не отправляются на ноды." in text
    )
    assert f'href="/servers/{world.node_ids["node-1"]}"' in page
    assert 'class="nav-link active" href="/servers"' in page
    assert_no_active_content(page)


async def test_list_shows_dashes_for_what_does_not_exist_yet(ui: Ui, world: World) -> None:
    page = (await ui.get("/servers")).text
    row = page.split(f'id="node-{world.node_ids["node-1"]}"', 1)[1].split("</tr>", 1)[0]
    assert text_of(row).count("—") >= 2  # telemt version and last poll
    assert "МСК" not in row


async def test_list_shows_real_values_once_they_exist(ui: Ui, world: World) -> None:
    polled_at = ui.env.clock.now() - 120
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(Node)
            .where(Node.id == world.node_ids["node-1"])
            .values(
                telemt_version="3.5.11",
                last_full_poll_ok_at=polled_at,
                last_fast_poll_ok_at=polled_at - 60,
            )
        )
    page = (await ui.get("/servers")).text
    row = page.split(f'id="node-{world.node_ids["node-1"]}"', 1)[1].split("</tr>", 1)[0]
    assert "3.5.11" in row
    assert "МСК" in row


@pytest.mark.parametrize(
    ("status", "label"),
    [
        ("new", "Новый"),
        ("provisioning", "Установка"),
        ("active", "Работает"),
        ("paused", "На паузе"),
        ("error", "Ошибка"),
    ],
)
async def test_list_labels_every_status(ui: Ui, world: World, status: str, label: str) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(Node).where(Node.id == world.node_ids["node-2"]).values(status=status)
        )
    page = (await ui.get("/servers")).text
    row = page.split(f'id="node-{world.node_ids["node-2"]}"', 1)[1].split("</tr>", 1)[0]
    assert label in text_of(row)


async def test_list_counts_live_entry_points_and_hides_removed_servers(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/servers")).text
    one = page.split(f'id="node-{world.node_ids["node-1"]}"', 1)[1].split("</tr>", 1)[0]
    two = page.split(f'id="node-{world.node_ids["node-2"]}"', 1)[1].split("</tr>", 1)[0]
    assert f'href="/servers/{world.node_ids["node-1"]}#entry-points">2</a>' in one
    assert f'href="/servers/{world.node_ids["node-2"]}#entry-points">1</a>' in two
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["second"], actor="cli", clock=ui.env.clock
        )
        await s.execute(
            update(Node).where(Node.id == world.node_ids["node-1"]).values(status="removed")
        )
    page = (await ui.get("/servers")).text
    assert f'id="node-{world.node_ids["node-1"]}"' not in page
    assert "node-1" not in text_of(page).split("Версия telemt", 1)[1]
    two = page.split(f'id="node-{world.node_ids["node-2"]}"', 1)[1].split("</tr>", 1)[0]
    assert '<span class="text-body-secondary">0</span>' in two


async def test_list_without_servers_is_an_empty_state(ui: Ui) -> None:
    response = await ui.get("/servers")
    assert response.status_code == 200
    assert "Серверов пока нет" in text_of(response.text)
    assert 'href="/servers/new"' in response.text


async def test_list_has_no_buttons_for_features_that_do_not_exist_yet(ui: Ui, world: World) -> None:
    await assert_no_dead_buttons(ui, "/servers")
    await assert_no_dead_buttons(ui, f"/servers/{world.node_ids['node-1']}")


async def assert_no_dead_buttons(ui: Ui, path: str) -> None:
    """Nothing on the page offers delete/pause/install/...: those arrive with milestone M6."""
    page = (await ui.get(path)).text
    main = page.split('<main class="app-main">', 1)[1]
    text = text_of(main)
    for word in ("Удалить сервер", "Приостановить", "Пауза", "Возобновить", "Установить"):
        assert word not in text, (path, word)
    for action in form_actions(main):
        assert not re.search(r"/(delete|pause|resume|install|remove|check|sync)\b", action), action


async def test_servers_unauthenticated_requests_are_redirected(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    async with ui.env.client() as anonymous:
        for path in ("/servers", "/servers/new", f"/servers/{node_id}", f"/servers/{node_id}/edit"):
            response = await anonymous.get(path)
            assert (response.status_code, response.headers["location"].split("?")[0]) == (
                303,
                "/login",
            )


# --- create -------------------------------------------------------------------------------------


async def test_new_form(ui: Ui, world: World) -> None:
    response = await ui.get("/servers/new")  # not swallowed by /servers/{id}
    assert response.status_code == 200
    page = response.text
    assert form_actions(page).count("/servers") == 1
    assert input_value(page, "csrf_token") == ui.csrf
    for name in (
        "name",
        "public_ipv4",
        "public_ipv6",
        "awg_ip",
        "tls_domain",
        "listen_port",
        "mirror_listen_port",
        "api_port",
        "ssh_port",
        "ssh_user",
        "api_auth",
        "notes",
        "layout",
    ):
        assert f'name="{name}"' in page, name
    assert input_value(page, "listen_port") == "443"
    assert input_value(page, "mirror_listen_port") == "8443"
    assert input_value(page, "api_port") == "9091"
    assert input_value(page, "ssh_port") == "22"
    assert input_value(page, "ssh_user") == "mtpanel"
    assert selected_option(page, "layout") == "managed"
    assert "10.66.0.0/24" in text_of(page)  # the AWG subnet from the settings
    assert (
        "Режим наблюдения: изменения сохраняются в панели и пока не отправляются на ноды."
        in text_of(page)
    )
    # the credential field is a write-only password input
    tag = re.search(r'<input[^>]*\bname="api_auth"[^>]*>', page)
    assert tag is not None
    assert 'type="password"' in tag.group(0)
    assert 'autocomplete="off"' in tag.group(0)
    assert "value=" not in tag.group(0)
    assert_no_active_content(page)


async def test_create_a_server_without_a_credential(ui: Ui, world: World) -> None:
    response = await ui.post("/servers", node_form(notes="Тестовый узел\nвторая строка"))
    assert response.status_code == 303
    node = await db_node(ui.env, "node-3")
    assert node is not None
    assert response.headers["location"] == f"/servers/{node.id}"
    page = (await ui.follow(response)).text
    assert any("Сервер «node-3» добавлен" in text for text in flash_texts(page))
    assert (node.status, node.mode, node.layout) == ("new", "observe", "managed")
    assert (node.public_ipv4, node.public_ipv6, node.awg_ip) == ("8.8.8.8", None, "10.66.0.13")
    assert (node.listen_port, node.mirror_listen_port, node.api_port, node.ssh_port) == (
        443,
        8443,
        9091,
        22,
    )
    assert node.notes == "Тестовый узел\nвторая строка"
    assert node.api_auth_enc is None
    (row,) = await audit_rows(ui.env, "node.create")
    assert row.entity_id == node.id
    assert row.actor.startswith("admin:")
    assert "не задан" in text_of(page)


async def test_create_a_server_with_a_credential_seals_it_and_never_shows_it(
    ui: Ui, world: World, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    response = await ui.post(
        "/servers",
        node_form(api_auth=f"  {API_KEY}\n", layout="legacy", public_ipv6="2606:4700:4700::1111"),
    )
    assert response.status_code == 303
    node = await db_node(ui.env, "node-3")
    assert node is not None
    assert node.layout == "legacy"
    assert node.public_ipv6 == "2606:4700:4700::1111"
    assert node.api_auth_enc is not None
    assert (
        box.open_str(node.api_auth_enc, nodes_domain.api_auth_context(node.id)) == API_KEY
    )  # stripped
    card = await ui.follow(response)
    assert "задан" in text_of(card.text)
    await assert_secret_nowhere(ui, API_KEY, caplog, response, card)


async def assert_secret_nowhere(
    ui: Ui, secret: str, caplog: pytest.LogCaptureFixture, *responses: object
) -> None:
    """The credential is in no response body, header, audit row or log record."""
    for response in responses:
        assert secret not in response.text, response.url  # type: ignore[attr-defined]
        assert secret not in str(response.headers)  # type: ignore[attr-defined]
    for row in await audit_rows(ui.env, web_only=False):
        assert secret not in json.dumps([row.summary, row.diff_json], ensure_ascii=False)
    assert secret not in caplog.text
    for path in ("/servers", "/servers/new", "/entry-points"):
        assert secret not in (await ui.get(path)).text


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"name": ""}, "name"),
        ({"name": "Bad Name"}, "name"),
        ({"name": "-bad"}, "name"),
        ({"name": "x" * 33}, "name"),
        ({"name": "node-1"}, "name"),  # taken
        ({"public_ipv4": ""}, "public_ipv4"),
        ({"public_ipv4": "abc"}, "public_ipv4"),
        ({"public_ipv4": "10.0.0.5"}, "public_ipv4"),
        ({"public_ipv4": "192.168.1.1"}, "public_ipv4"),
        ({"public_ipv4": "172.16.0.9"}, "public_ipv4"),
        ({"public_ipv4": "127.0.0.1"}, "public_ipv4"),
        ({"public_ipv4": "100.64.0.1"}, "public_ipv4"),
        ({"public_ipv4": "169.254.1.1"}, "public_ipv4"),
        ({"public_ipv4": "224.0.0.1"}, "public_ipv4"),
        ({"public_ipv4": "0.0.0.0"}, "public_ipv4"),  # noqa: S104
        ({"public_ipv4": "2606:4700:4700::1111"}, "public_ipv4"),
        ({"public_ipv6": "fe80::1"}, "public_ipv6"),
        ({"public_ipv6": "::1"}, "public_ipv6"),
        ({"public_ipv6": "abc"}, "public_ipv6"),
        ({"public_ipv6": "8.8.4.4"}, "public_ipv6"),
        ({"awg_ip": ""}, "awg_ip"),
        ({"awg_ip": "abc"}, "awg_ip"),
        ({"awg_ip": "10.67.0.5"}, "awg_ip"),  # outside the subnet
        ({"awg_ip": "10.66.0.1"}, "awg_ip"),  # the hub
        ({"awg_ip": "10.66.0.200"}, "awg_ip"),  # the probe
        ({"awg_ip": "10.66.0.0"}, "awg_ip"),  # the network address
        ({"awg_ip": "10.66.0.255"}, "awg_ip"),  # broadcast
        ({"awg_ip": "10.66.0.11"}, "awg_ip"),  # taken by node-1
        ({"tls_domain": ""}, "tls_domain"),
        ({"tls_domain": "nodot"}, "tls_domain"),
        ({"tls_domain": "bad domain.com"}, "tls_domain"),
        ({"tls_domain": "1.2.3.4"}, "tls_domain"),
        ({"listen_port": "0"}, "listen_port"),
        ({"listen_port": "65536"}, "listen_port"),
        ({"mirror_listen_port": "abc"}, "mirror_listen_port"),
        ({"api_port": ""}, "api_port"),
        ({"ssh_port": "-1"}, "ssh_port"),
        ({"mirror_listen_port": "443"}, "mirror_listen_port"),  # same as the proxy port
        ({"api_port": "22"}, "ssh_port"),  # same as the SSH port (filed under the later field)
        ({"ssh_user": ""}, "ssh_user"),
        ({"ssh_user": "Root"}, "ssh_user"),
        ({"ssh_user": "1bad"}, "ssh_user"),
        ({"ssh_user": "a b"}, "ssh_user"),
        ({"layout": "weird"}, "layout"),
        ({"notes": "x" * 2001}, "notes"),
        ({"api_auth": "short"}, "api_auth"),
        ({"api_auth": 'quote"inside-secret-value'}, "api_auth"),
        ({"api_auth": "back\\slash-secret-value"}, "api_auth"),
        ({"api_auth": "Bearer ünï-secret-value"}, "api_auth"),
    ],
)
async def test_invalid_create_rerenders_with_values_and_an_error(
    ui: Ui, world: World, overrides: dict[str, str], field: str
) -> None:
    before = await node_count(ui)
    response = await ui.post("/servers", node_form(**overrides))
    assert response.status_code == 422, (overrides, response.text[:300])
    page = response.text
    assert_field_error(page, field)
    assert_no_active_content(page)
    assert await node_count(ui) == before
    assert await audit_rows(ui.env, "node.create") == []
    for name in ("name", "public_ipv4", "awg_ip", "tls_domain", "ssh_user"):
        if name in overrides and overrides[name] and len(overrides[name]) < 100:
            assert input_value(page, name) == overrides[name]
    if "name" not in overrides:
        assert input_value(page, "name") == "node-3"
    # the credential is never put back into the page
    if overrides.get("api_auth"):
        assert overrides["api_auth"] not in page
    assert input_value(page, "api_auth") is None


async def test_failed_create_keeps_the_other_values_but_not_the_credential(
    ui: Ui, world: World
) -> None:
    response = await ui.post(
        "/servers",
        node_form(
            name="keep-me",
            public_ipv4="10.1.1.1",
            listen_port="4443",
            layout="legacy",
            notes="важно",
            api_auth=API_KEY,
        ),
    )
    assert response.status_code == 422
    page = response.text
    assert input_value(page, "name") == "keep-me"
    assert input_value(page, "listen_port") == "4443"
    assert selected_option(page, "layout") == "legacy"
    assert "важно" in page
    assert API_KEY not in page
    assert API_KEY not in str(response.headers)


async def test_master_key_unavailable_only_blocks_the_credential(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    ui.env.app.state.secret_box = None
    for variable in ("CREDENTIALS_DIRECTORY", "MTPANEL_MASTER_KEY_FILE"):
        monkeypatch.delenv(variable, raising=False)
    refused = await ui.post("/servers", node_form(api_auth=API_KEY))
    assert refused.status_code == 422
    assert "Мастер-ключ панели недоступен" in text_of(refused.text)
    assert API_KEY not in refused.text
    assert await db_node(ui.env, "node-3") is None
    assert API_KEY not in caplog.text
    plain = await ui.post("/servers", node_form())
    assert plain.status_code == 303
    assert await db_node(ui.env, "node-3") is not None


async def test_master_key_is_loaded_from_the_key_file_and_cached(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    key_file = tmp_path / "master.key"
    key_file.write_bytes(bytes(range(32)))
    key_file.chmod(0o400)
    ui.env.app.state.secret_box = None
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key_file))
    assert (await ui.post("/servers", node_form(api_auth=API_KEY))).status_code == 303
    node = await db_node(ui.env, "node-3")
    assert node is not None
    assert node.api_auth_enc is not None
    box = SecretBox(bytes(range(32)))
    assert box.open_str(node.api_auth_enc, nodes_domain.api_auth_context(node.id)) == API_KEY
    assert isinstance(ui.env.app.state.secret_box, SecretBox)


# --- card ---------------------------------------------------------------------------------------


async def test_card_shows_the_facts_and_the_entry_points(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.get(f"/servers/{node_id}")
    assert response.status_code == 200
    page = response.text
    text = text_of(page)
    for needle in (
        "node-1",
        "93.184.216.34",
        "10.66.0.11",
        "a.example.com",
        "443",
        "8443",
        "9091",
        "mtpanel, порт 22",
        "Основной",
        "Зеркало 1",
        "proxy1.example.com:443",
        "mirror1.example.com:443",
        "Наблюдение: панель только читает состояние сервера и ничего на него не записывает.",
    ):
        assert needle in text, needle
    assert "proxy2.example.com" not in text  # another server's entry point
    assert f'href="/entry-points/{world.entry_ids["main"]}/edit"' in page
    assert f'href="/entry-points/new?node={node_id}"' in page
    assert f'href="/servers/{node_id}/edit"' in page
    assert_no_active_content(page)


async def test_card_is_honest_about_data_that_does_not_exist_yet(ui: Ui, world: World) -> None:
    text = text_of((await ui.get(f"/servers/{world.node_ids['node-1']}")).text)
    assert "Нет данных за последние 14 дней" in text
    assert "Нет данных: воркер ещё не прислал сводку по этому серверу" in text
    assert "Сервер не опрашивается" in text
    assert "Версия telemt —" in text
    assert "Последний опрос —" in text
    assert "не задан" in text


async def test_card_with_real_observations_shows_them(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(Node)
            .where(Node.id == node_id)
            .values(telemt_version="3.5.11", last_full_poll_ok_at=ui.env.clock.now() - 30)
        )
    text = text_of((await ui.get(f"/servers/{node_id}")).text)
    assert "Версия telemt 3.5.11" in text
    assert "Последний опрос —" not in text


async def test_card_of_a_server_without_entry_points_offers_to_add_one(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["second"], actor="cli", clock=ui.env.clock
        )
    page = (await ui.get(f"/servers/{world.node_ids['node-2']}")).text
    assert "У сервера нет точек входа" in text_of(page)
    assert f'href="/entry-points/new?node={world.node_ids["node-2"]}"' in page


async def test_card_shows_legacy_layout_and_notes(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(Node)
            .where(Node.id == world.node_ids["node-1"])
            .values(layout="legacy", notes="первая\nвторая")
        )
    text = text_of((await ui.get(f"/servers/{world.node_ids['node-1']}")).text)
    assert "установлен не панелью" in text
    assert "первая вторая" in text


@pytest.mark.parametrize("bad_id", ["999999", "abc", "0", "-1", "99999999999999999999", "1.5"])
async def test_unknown_or_malformed_ids_are_a_404(ui: Ui, world: World, bad_id: str) -> None:
    for response in (
        await ui.get(f"/servers/{bad_id}"),
        await ui.get(f"/servers/{bad_id}/edit"),
        await ui.post(f"/servers/{bad_id}", edit_form()),
        await ui.post(f"/servers/{bad_id}/api-auth", {"api_auth": API_KEY}),
    ):
        assert response.status_code == 404, (bad_id, response.status_code)
        assert "Сервер не найден" in text_of(response.text)


async def test_a_removed_server_has_a_read_only_card(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Node).where(Node.id == node_id).values(status="removed"))
    page = (await ui.get(f"/servers/{node_id}")).text
    assert "Выведена из эксплуатации" in text_of(page)
    assert f'href="/servers/{node_id}/edit"' not in page
    assert f'action="/servers/{node_id}/api-auth' not in page
    for response in (
        await ui.get(f"/servers/{node_id}/edit"),
        await ui.post(f"/servers/{node_id}", edit_form(name="node-2")),
        await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": API_KEY}),
    ):
        assert response.status_code == 409
        assert "удалён из реестра" in text_of(response.text)
    node = await db_node(ui.env, "node-2")
    assert node is not None
    assert node.api_auth_enc is None


# --- edit ---------------------------------------------------------------------------------------


async def test_edit_form_is_prefilled_without_the_credential_or_the_layout(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.get(f"/servers/{node_id}/edit")
    assert response.status_code == 200
    page = response.text
    assert input_value(page, "name") == "node-1"
    assert input_value(page, "public_ipv4") == "93.184.216.34"
    assert input_value(page, "awg_ip") == "10.66.0.11"
    assert input_value(page, "tls_domain") == "a.example.com"
    assert input_value(page, "listen_port") == "443"
    assert 'name="api_auth"' not in page
    assert 'name="layout"' not in page
    assert f'action="/servers/{node_id}"' in page
    assert_no_active_content(page)


async def test_edit_saves_and_audits(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(
        f"/servers/{node_id}",
        edit_form(
            name="node-one",
            public_ipv4="8.8.4.4",
            public_ipv6="2606:4700:4700::1001",
            awg_ip="10.66.0.30",
            tls_domain="new.example.com",
            listen_port="444",
            mirror_listen_port="8444",
            api_port="9092",
            ssh_port="2222",
            ssh_user="deploy",
            notes="Обновлено",
        ),
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/servers/{node_id}"
    assert "Сервер «node-one» сохранён." in flash_texts((await ui.follow(response)).text)
    node = await db_node(ui.env, "node-one")
    assert node is not None
    assert (node.public_ipv4, node.public_ipv6, node.awg_ip) == (
        "8.8.4.4",
        "2606:4700:4700::1001",
        "10.66.0.30",
    )
    assert (node.listen_port, node.mirror_listen_port, node.api_port, node.ssh_port) == (
        444,
        8444,
        9092,
        2222,
    )
    assert (node.ssh_user, node.tls_domain, node.notes) == (
        "deploy",
        "new.example.com",
        "Обновлено",
    )
    (row,) = await audit_rows(ui.env, "node.update")
    assert row.entity_id == node_id
    assert "node-one" in row.summary


async def test_edit_can_clear_ipv6_and_notes_and_a_no_op_writes_nothing(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    assert (await ui.post(f"/servers/{node_id}", edit_form())).status_code == 303
    assert await audit_rows(ui.env, "node.update") == []
    async with write_tx(ui.env.sm) as s:
        await nodes_domain.update_node(
            s,
            node_id,
            actor="cli",
            public_ipv6="2606:4700:4700::1001",
            notes="x",
            clock=ui.env.clock,
        )
    assert (
        await ui.post(f"/servers/{node_id}", edit_form(public_ipv6="", notes=""))
    ).status_code == 303
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert (node.public_ipv6, node.notes) == (None, None)


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"name": "node-2"}, "name"),
        ({"name": "Bad"}, "name"),
        ({"public_ipv4": "10.0.0.1"}, "public_ipv4"),
        ({"awg_ip": "10.66.0.12"}, "awg_ip"),  # node-2's
        ({"awg_ip": "10.99.0.1"}, "awg_ip"),
        ({"tls_domain": "x"}, "tls_domain"),
        ({"mirror_listen_port": "443"}, "mirror_listen_port"),
        ({"listen_port": "99999"}, "listen_port"),
        ({"ssh_user": "ROOT"}, "ssh_user"),
        ({"notes": "n" * 2001}, "notes"),
    ],
)
async def test_invalid_edit_rerenders_with_values_and_changes_nothing(
    ui: Ui, world: World, overrides: dict[str, str], field: str
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}", edit_form(**overrides))
    assert response.status_code == 422, overrides
    assert_field_error(response.text, field)
    assert_no_active_content(response.text)
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert (node.name, node.public_ipv4, node.awg_ip, node.tls_domain) == (
        "node-1",
        "93.184.216.34",
        "10.66.0.11",
        "a.example.com",
    )
    assert await audit_rows(ui.env, "node.update") == []
    for name in ("name", "awg_ip", "public_ipv4", "tls_domain"):
        if name in overrides and len(overrides[name]) < 100:
            assert input_value(response.text, name) == overrides[name]


async def test_xss_in_notes_is_escaped_everywhere(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    saved = await ui.post(f"/servers/{node_id}", edit_form(notes=XSS))
    assert saved.status_code == 303
    card = (await ui.follow(saved)).text
    edit = (await ui.get(f"/servers/{node_id}/edit")).text
    failed = (await ui.post(f"/servers/{node_id}", edit_form(notes=XSS, name="Bad"))).text
    created = (await ui.post("/servers", node_form(notes=XSS, public_ipv4="10.1.1.1"))).text
    for page in (card, edit, failed, created):
        assert_no_active_content(page)
        for marker in ESCAPED_MARKERS:
            assert marker not in page
    assert "&lt;script&gt;alert(1)" in card
    assert "&lt;script&gt;alert(1)" in edit


# --- the API credential -------------------------------------------------------------------------


async def test_set_the_credential_then_rotate_it(
    ui: Ui, world: World, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    node_id = world.node_ids["node-1"]
    first = await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": f" {API_KEY} "})
    assert first.status_code == 303
    assert first.headers["location"] == f"/servers/{node_id}"
    card = await ui.follow(first)
    assert "Ключ API сервера «node-1» задан." in flash_texts(card.text)
    assert "Ключ API: задан" in text_of(card.text)
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert node.api_auth_enc is not None
    assert box.open_str(node.api_auth_enc, nodes_domain.api_auth_context(node_id)) == API_KEY
    assert node.api_auth_prev_enc is None
    # replacing keeps the previous value for the worker and says so
    second = await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": API_KEY_2})
    assert second.status_code == 303
    card2 = await ui.follow(second)
    assert "Ключ API сервера «node-1» заменён." in flash_texts(card2.text)
    assert "Предыдущий ключ хранится" in text_of(card2.text)
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert node.api_auth_enc is not None
    assert node.api_auth_prev_enc is not None
    assert box.open_str(node.api_auth_enc, nodes_domain.api_auth_context(node_id)) == API_KEY_2
    assert box.open_str(node.api_auth_prev_enc, nodes_domain.api_auth_context(node_id)) == API_KEY
    rows = await audit_rows(ui.env, "node.api_auth")
    assert [json.loads(row.diff_json) for row in rows] == [
        {"credential": "set"},
        {"credential": "rotated"},
    ]
    for secret in (API_KEY, API_KEY_2):
        await assert_secret_nowhere(ui, secret, caplog, first, card, second, card2)
        assert secret not in (await ui.get(f"/servers/{node_id}/edit")).text
        assert secret not in (await ui.get(f"/servers/{node_id}")).text


async def test_setting_the_same_credential_again_is_a_no_op(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    assert (await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": API_KEY})).status_code == 303
    assert (await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": API_KEY})).status_code == 303
    assert len(await audit_rows(ui.env, "node.api_auth")) == 1
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert node.api_auth_prev_enc is None


@pytest.mark.parametrize("value", ["", "   ", "\t\n"])
async def test_an_empty_credential_is_refused(ui: Ui, world: World, value: str) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": value})
    assert response.status_code == 422
    assert "Введите ключ API" in text_of(response.text)
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert node.api_auth_enc is None
    assert await audit_rows(ui.env, "node.api_auth") == []


@pytest.mark.parametrize(
    "value",
    [
        "short",
        'quote"inside-secret-value',
        "back\\slash-secret-value",
        "ünï-secret-value-1",
        "x" * 513,
    ],
)
async def test_an_invalid_credential_is_refused_and_not_echoed(
    ui: Ui, world: World, value: str
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": value})
    assert response.status_code == 422
    page = response.text
    assert_field_error(
        page, "api_auth"
    ) if 'name="api_auth"' in page and 'id="e-api_auth"' in page else None
    assert "от 8 до 512" in text_of(page)
    if len(value) < 100:
        assert value not in page
    tag = re.search(r'<input[^>]*\bname="api_auth"[^>]*>', page)
    assert tag is not None
    assert "value=" not in tag.group(0)
    assert 'type="password"' in tag.group(0)
    assert 'autocomplete="off"' in tag.group(0)
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert node.api_auth_enc is None


async def test_card_form_uses_a_password_input(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/servers/{world.node_ids['node-1']}")).text
    tag = re.search(r'<input[^>]*\bname="api_auth"[^>]*>', page)
    assert tag is not None
    assert 'type="password"' in tag.group(0)
    assert 'autocomplete="off"' in tag.group(0)
    assert "value=" not in tag.group(0)


async def test_credential_with_a_missing_master_key_is_a_form_error(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui.env.app.state.secret_box = None
    for variable in ("CREDENTIALS_DIRECTORY", "MTPANEL_MASTER_KEY_FILE"):
        monkeypatch.delenv(variable, raising=False)
    response = await ui.post(f"/servers/{world.node_ids['node-1']}/api-auth", {"api_auth": API_KEY})
    assert response.status_code == 422
    assert "Мастер-ключ панели недоступен" in text_of(response.text)
    assert API_KEY not in response.text


async def test_the_card_replace_button_asks_for_confirmation_only_when_a_key_exists(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    before = (await ui.get(f"/servers/{node_id}")).text
    assert "Сохранить ключ" in before
    assert "data-confirm" not in before.split('id="api-auth"', 1)[1].split("</section>", 1)[0]
    await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": API_KEY})
    after = (await ui.get(f"/servers/{node_id}")).text
    assert "Заменить ключ" in after
    assert "data-confirm" in after.split('id="api-auth"', 1)[1].split("</section>", 1)[0]


# --- CSRF ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("which", ["create", "update", "api-auth"])
async def test_every_post_needs_the_csrf_token(
    ui: Ui, world: World, which: str, caplog: pytest.LogCaptureFixture
) -> None:
    node_id = world.node_ids["node-1"]
    url, data = {
        "create": ("/servers", node_form(api_auth=API_KEY)),
        "update": (f"/servers/{node_id}", edit_form(name="hijacked")),
        "api-auth": (f"/servers/{node_id}/api-auth", {"api_auth": API_KEY}),
    }[which]
    assert (await ui.post(url, data, csrf=False)).status_code == 403
    assert (await ui.client.post(url, data={**data, "csrf_token": "y" * 43})).status_code == 403
    node = await db_node(ui.env, "node-1")
    assert node is not None
    assert (node.name, node.api_auth_enc) == ("node-1", None)
    assert await db_node(ui.env, "node-3") is None
    assert await catalog_audit(ui.env) == []
    assert API_KEY not in caplog.text


async def test_no_user_secret_appears_on_any_server_page(ui: Ui, world: World) -> None:
    from tests.integration.ui_catalog.conftest import ALL_SECRETS

    node_id = world.node_ids["node-1"]
    pages = [
        (await ui.get("/servers")).text,
        (await ui.get("/servers/new")).text,
        (await ui.get(f"/servers/{node_id}")).text,
        (await ui.get(f"/servers/{node_id}/edit")).text,
        (await ui.post("/servers", node_form(name=""))).text,
        (await ui.get("/servers/999999")).text,
    ]
    for page in pages:
        for secret in ALL_SECRETS:
            assert secret not in page


async def test_a_refused_credential_shows_a_banner_at_the_top(ui: Ui, world: World) -> None:
    page = (
        await ui.post(f"/servers/{world.node_ids['node-1']}/api-auth", {"api_auth": "short"})
    ).text
    assert "Ключ API не сохранён. " in text_of(page)
    assert 'href="#api-auth"' in page
    assert 'id="api-auth"' in page
