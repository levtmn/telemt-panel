"""The Entry points and mirrors screens: list, create, edit, retire, reorder, link preview."""

from __future__ import annotations

import pytest
from sqlalchemy import update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node
from mtpanel.domain import entry_points as ep_domain
from mtpanel.domain.entry_points import SAMPLE_SECRET
from mtpanel.links import build_links
from tests.integration.ui_catalog.conftest import (
    ALL_SECRETS,
    ESCAPED_MARKERS,
    XSS,
    Ui,
    World,
    assert_field_error,
    assert_no_active_content,
    audit_rows,
    catalog_audit,
    db_entry,
    entry_order,
    flash_texts,
    form_actions,
    input_value,
    is_checked,
    selected_option,
    text_of,
)


def ep_form(world: World, **overrides: str) -> dict[str, str]:
    data = {
        "node_id": str(world.node_ids["node-2"]),
        "kind": "direct",
        "label": "Новая точка",
        "host": "new.example.com",
        "port": "443",
        "tls_domain": "",
        "mirror_source_ip": "",
        "sort_order": "",
        "in_links": "1",
        "probe_enabled": "1",
    }
    data.update(overrides)
    return data


async def live_entries(ui: Ui) -> list[ep_domain.EntryPointRow]:
    async with read_session(ui.env.sm) as s:
        return await ep_domain.list_entry_points(s)


# --- list ---------------------------------------------------------------------------------------


async def test_list_groups_entry_points_by_server(ui: Ui, world: World) -> None:
    response = await ui.get("/entry-points")
    assert response.status_code == 200
    page = response.text
    text = text_of(page)
    assert page.index("node-1</a>") < page.index("Основной") < page.index("node-2</a>")
    assert page.index("node-2</a>") < page.index("Второй")
    for needle in (
        "Основной",
        "Зеркало 1",
        "Второй",
        "proxy1.example.com:443",
        "mirror1.example.com:443",
        "proxy2.example.com:443",
        "a.example.com",
        "b.example.com",
        "198.51.100.7",
        "Прямая",
        "Зеркало",
    ):
        assert needle in text
    assert f'href="/servers/{world.node_ids["node-1"]}"' in page
    assert f'href="/entry-points/{world.entry_ids["main"]}/edit"' in page
    assert 'class="nav-link active" href="/entry-points"' in page
    assert (
        "Режим наблюдения: изменения сохраняются в панели и пока не отправляются на ноды." in text
    )
    assert_no_active_content(page)


async def test_list_marks_in_links_and_probe_flags(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.update_entry_point(
            s,
            world.entry_ids["second"],
            actor="cli",
            in_links=False,
            probe_enabled=False,
            clock=ui.env.clock,
        )
    page = (await ui.get("/entry-points")).text
    row = page.split(f'id="ep-{world.entry_ids["second"]}"', 1)[1].split("</tr>", 1)[0]
    assert row.count('text-bg-secondary">нет') == 2
    main_row = page.split(f'id="ep-{world.entry_ids["main"]}"', 1)[1].split("</tr>", 1)[0]
    assert main_row.count('text-bg-success">да') == 2


async def test_list_shows_a_server_without_entry_points_with_an_add_link(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["second"], actor="cli", clock=ui.env.clock
        )
    page = (await ui.get("/entry-points")).text
    assert "У этого сервера пока нет точек входа" in text_of(page)
    assert f'href="/entry-points/new?node={world.node_ids["node-2"]}"' in page


async def test_list_without_any_server_points_to_the_servers_page(ui: Ui) -> None:
    response = await ui.get("/entry-points")
    assert response.status_code == 200
    text = text_of(response.text)
    assert "Пока нет ни одного сервера" in text
    assert 'href="/servers/new"' in response.text
    assert 'href="/entry-points/new"' not in response.text
    assert "Пока ни одна точка входа не попадает в ссылки" in text


async def test_retired_entries_are_hidden_behind_a_toggle(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["mirror"], actor="cli", clock=ui.env.clock
        )
    default = (await ui.get("/entry-points")).text
    assert "Зеркало 1" not in default.split("Как выглядят ссылки")[0]
    assert "Показать выведенные (1)" in text_of(default)
    assert 'href="/entry-points?retired=1"' in default
    shown = (await ui.get("/entry-points?retired=1")).text
    text = text_of(shown)
    assert "Зеркало 1" in shown.split("Как выглядят ссылки")[0]
    assert "выведена" in text
    assert "Скрыть выведенные" in text
    # a retired entry has no edit link and no arrows
    retired_row = shown.split(f'id="ep-{world.entry_ids["mirror"]}"', 1)[1].split("</tr>", 1)[0]
    assert "/edit" not in retired_row
    assert "/entry-points/reorder" not in retired_row
    # and it is never in the link preview
    assert "mirror1.example.com" not in shown.split("Как выглядят ссылки")[1]


@pytest.mark.parametrize(
    "junk", ["yes", "0", "true", "", "1%00", "%ff", "1&retired=0", "' OR 1=1 --"]
)
async def test_the_retired_parameter_only_accepts_1(ui: Ui, world: World, junk: str) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["mirror"], actor="cli", clock=ui.env.clock
        )
    response = await ui.get(f"/entry-points?retired={junk}")
    assert response.status_code == 200
    page = response.text.split("Как выглядят ссылки")[0]
    assert "выведена" not in page  # a repeated parameter: the last value counts ("0")


async def test_list_unauthenticated_is_redirected(ui: Ui, world: World) -> None:
    async with ui.env.client() as anonymous:
        for path in (
            "/entry-points",
            "/entry-points/new",
            f"/entry-points/{world.entry_ids['main']}/edit",
        ):
            response = await anonymous.get(path)
            assert (response.status_code, response.headers["location"].split("?")[0]) == (
                303,
                "/login",
            )


# --- link preview -------------------------------------------------------------------------------


async def test_link_preview_uses_the_sample_secret_and_says_so(ui: Ui, world: World) -> None:
    page = (await ui.get("/entry-points")).text
    text = text_of(page)
    assert "Как выглядят ссылки" in text
    assert "Это пример" in text
    assert SAMPLE_SECRET in text
    assert "Настоящие ссылки видны только в карточке пользователя" in text
    async with read_session(ui.env.sm) as s:
        links = build_links(SAMPLE_SECRET, await ep_domain.list_link_entry_points(s))
    assert len(links) == 3
    positions = [text.index(link.url) for link in links]
    assert positions == sorted(positions)  # the order is the global order
    for secret in ALL_SECRETS:
        assert secret not in page


async def test_link_preview_leaves_out_what_users_do_not_get(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.update_entry_point(
            s, world.entry_ids["main"], actor="cli", in_links=False, clock=ui.env.clock
        )
        await ep_domain.retire_entry_point(
            s, world.entry_ids["second"], actor="cli", clock=ui.env.clock
        )
    text = text_of((await ui.get("/entry-points")).text)
    preview = text.split("Как выглядят ссылки", 1)[1]
    assert "mirror1.example.com" in preview
    assert "proxy1.example.com" not in preview
    assert "proxy2.example.com" not in preview


async def test_link_preview_leaves_out_entries_of_a_removed_server(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(Node).where(Node.id == world.node_ids["node-2"]).values(status="removed")
        )
    page = (await ui.get("/entry-points")).text
    preview = text_of(page).split("Как выглядят ссылки", 1)[1]
    assert "proxy2.example.com" not in preview
    assert "proxy1.example.com" in preview


async def test_link_preview_without_links_is_an_honest_empty_state(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        for entry_id in world.entry_ids.values():
            await ep_domain.update_entry_point(
                s, entry_id, actor="cli", in_links=False, clock=ui.env.clock
            )
    text = text_of((await ui.get("/entry-points")).text)
    assert "Пока ни одна точка входа не попадает в ссылки" in text


# --- create -------------------------------------------------------------------------------------


async def test_new_form_fields_csrf_and_defaults(ui: Ui, world: World) -> None:
    response = await ui.get("/entry-points/new")
    assert response.status_code == 200
    page = response.text
    assert form_actions(page).count("/entry-points") == 1
    assert input_value(page, "csrf_token") == ui.csrf
    for name in ("label", "host", "port", "tls_domain", "mirror_source_ip", "sort_order"):
        assert f'name="{name}"' in page
    assert input_value(page, "port") == "443"
    assert is_checked(page, "in_links")
    assert is_checked(page, "probe_enabled")
    assert selected_option(page, "kind") == "direct"
    assert selected_option(page, "node_id") == ""  # nothing chosen yet ...
    assert "— выберите сервер —" in page  # ... a placeholder keeps the browser from picking one
    assert 'class="cat-mirror-only"' in page
    assert_no_active_content(page)


async def test_new_form_preselects_the_server_from_the_query(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    page = (await ui.get(f"/entry-points/new?node={node_id}")).text
    assert selected_option(page, "node_id") == str(node_id)
    assert "— выберите сервер —" not in page


@pytest.mark.parametrize(
    "junk", ["abc", "0", "-1", "999999", "99999999999999999999", "1.5", "%00", "1 2"]
)
async def test_new_form_ignores_a_bad_server_parameter(ui: Ui, world: World, junk: str) -> None:
    response = await ui.get(f"/entry-points/new?node={junk}")
    assert response.status_code == 200
    assert selected_option(response.text, "node_id") == ""


async def test_new_form_with_one_server_selects_it(ui: Ui) -> None:
    from mtpanel.domain import nodes

    async with write_tx(ui.env.sm) as s:
        node = await nodes.create_node(
            s,
            actor="cli",
            name="solo",
            public_ipv4="93.184.216.34",
            awg_ip="10.66.0.50",
            tls_domain="solo.example.com",
            settings=ui.env.settings,
            clock=ui.env.clock,
        )
    page = (await ui.get("/entry-points/new")).text
    assert selected_option(page, "node_id") == str(node.id)


async def test_new_form_without_servers_cannot_be_submitted(ui: Ui) -> None:
    page = (await ui.get("/entry-points/new")).text
    assert "Нет ни одного сервера" in text_of(page)
    assert "disabled" in page.split("Добавить точку входа</button>")[0].rsplit("<button", 1)[1]


async def test_create_a_direct_entry_point(ui: Ui, world: World) -> None:
    response = await ui.post("/entry-points", ep_form(world, label="Резерв"))
    assert response.status_code == 303
    entry = (await live_entries(ui))[-1]
    assert response.headers["location"] == f"/entry-points#ep-{entry.id}"
    page = (await ui.follow(response)).text
    assert "Точка входа «Резерв» добавлена." in flash_texts(page)
    assert (entry.label, entry.kind, entry.host, entry.port) == (
        "Резерв",
        "direct",
        "new.example.com",
        443,
    )
    assert entry.tls_domain == "b.example.com"  # an empty field takes the server's domain
    assert entry.node_id == world.node_ids["node-2"]
    assert entry.mirror_source_ip is None
    assert (entry.in_links, entry.probe_enabled) == (True, True)
    assert entry.sort_order == 40  # appended after 10, 20, 30
    (row,) = await audit_rows(ui.env, "entry_point.create")
    assert row.entity_id == entry.id
    assert row.actor.startswith("admin:")
    assert "new.example.com" in text_of(page).split("Как выглядят ссылки", 1)[1]


async def test_create_a_mirror_normalises_the_source_ip(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/entry-points",
        ep_form(
            world,
            kind="mirror",
            label="Зеркало 2",
            host="Mirror2.Example.COM",
            port="8443",
            mirror_source_ip="::ffff:198.51.100.9",
            tls_domain="custom.example.com",
            in_links="",
            probe_enabled="",
        ),
    )
    assert response.status_code == 303
    entry = (await live_entries(ui))[-1]
    assert (entry.kind, entry.host, entry.port) == ("mirror", "mirror2.example.com", 8443)
    assert entry.mirror_source_ip == "198.51.100.9"
    assert entry.tls_domain == "custom.example.com"
    assert (entry.in_links, entry.probe_enabled) == (False, False)


async def test_create_with_an_explicit_sort_order(ui: Ui, world: World) -> None:
    response = await ui.post("/entry-points", ep_form(world, sort_order="5"))
    assert response.status_code == 303
    assert (await entry_order(ui.env))[0] == "Новая точка"


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"node_id": ""}, "node_id"),
        ({"node_id": "999"}, "node_id"),
        ({"node_id": "abc"}, "node_id"),
        ({"kind": "relay"}, "kind"),
        ({"kind": ""}, "kind"),
        ({"label": ""}, "label"),
        ({"label": "x" * 65}, "label"),
        ({"host": ""}, "host"),
        ({"host": "bad host name"}, "host"),
        ({"host": "127.0.0.1"}, "host"),
        ({"host": "0.0.0.0"}, "host"),  # noqa: S104
        ({"host": "224.0.0.1"}, "host"),
        ({"host": "nodot"}, "host"),
        ({"host": "x" * 300}, "host"),
        ({"host": "proxy1.example.com", "tls_domain": "a.example.com"}, "host"),  # taken
        ({"port": "0"}, "port"),
        ({"port": "65536"}, "port"),
        ({"port": "abc"}, "port"),
        ({"port": ""}, "port"),
        ({"tls_domain": "no_dots"}, "tls_domain"),
        ({"tls_domain": "bad domain.com"}, "tls_domain"),
        ({"kind": "mirror"}, "mirror_source_ip"),  # a mirror needs its source IP
        ({"kind": "mirror", "mirror_source_ip": "not-an-ip"}, "mirror_source_ip"),
        ({"kind": "mirror", "mirror_source_ip": "127.0.0.1"}, "mirror_source_ip"),
        ({"mirror_source_ip": "198.51.100.9"}, "mirror_source_ip"),  # direct with a mirror IP
        ({"sort_order": "x"}, "sort_order"),
        ({"sort_order": "1000001"}, "sort_order"),
    ],
)
async def test_invalid_create_rerenders_with_values_and_an_error(
    ui: Ui, world: World, overrides: dict[str, str], field: str
) -> None:
    before = await entry_order(ui.env)
    response = await ui.post("/entry-points", ep_form(world, **overrides))
    assert response.status_code == 422, (overrides, response.text[:300])
    page = response.text
    assert_field_error(page, field)
    assert_no_active_content(page)
    assert await entry_order(ui.env) == before
    assert await audit_rows(ui.env, "entry_point.create") == []
    if "label" not in overrides:
        assert input_value(page, "label") == "Новая точка"
    for name in ("host", "port", "label", "tls_domain", "sort_order", "mirror_source_ip"):
        if name in overrides and overrides[name] and len(overrides[name]) < 100:
            assert input_value(page, name) == overrides[name]


async def test_a_duplicate_address_names_the_address_in_russian(ui: Ui, world: World) -> None:
    form = ep_form(world, host="proxy1.example.com", tls_domain="A.example.com")
    response = await ui.post("/entry-points", form)
    assert response.status_code == 422
    assert "Точка входа proxy1.example.com:443 с TLS-доменом a.example.com уже есть" in text_of(
        response.text
    )
    # the same host on another port is fine
    assert (await ui.post("/entry-points", dict(form, port="444"))).status_code == 303
    # the same front address with another TLS name is fine too (SNI routing)
    assert (
        await ui.post("/entry-points", dict(form, tls_domain="third.example.com", label="Третья"))
    ).status_code == 303
    live = await live_entries(ui)
    domains = [e.tls_domain for e in live if e.host == "proxy1.example.com" and e.port == 443]
    assert sorted(domains) == ["a.example.com", "third.example.com"]


async def test_a_mirror_may_share_host_and_port_of_a_direct_entry_with_another_domain(
    ui: Ui, world: World
) -> None:
    form = ep_form(
        world,
        kind="mirror",
        host="proxy1.example.com",
        tls_domain="mirror-name.example.com",
        mirror_source_ip="198.51.100.77",
        label="Зеркало на том же адресе",
    )
    assert (await ui.post("/entry-points", form)).status_code == 303
    again = await ui.post("/entry-points", dict(form, mirror_source_ip="198.51.100.78"))
    assert again.status_code == 422
    assert "с TLS-доменом mirror-name.example.com уже есть" in text_of(again.text)


async def test_edit_of_the_tls_domain_is_checked_against_the_triple(ui: Ui, world: World) -> None:
    other = await ui.post(
        "/entry-points",
        ep_form(world, host="proxy1.example.com", tls_domain="third.example.com", label="Третья"),
    )
    assert other.status_code == 303
    entry_id = world.entry_ids["main"]
    same = ep_form(
        world,
        node_id=str(world.node_ids["node-1"]),
        label="Основной",
        host="proxy1.example.com",
        tls_domain="Third.Example.com",
    )
    refused = await ui.post(f"/entry-points/{entry_id}", same)
    assert refused.status_code == 422
    assert "с TLS-доменом third.example.com уже есть" in text_of(refused.text)
    free = await ui.post(f"/entry-points/{entry_id}", dict(same, tls_domain="fourth.example.com"))
    assert free.status_code == 303
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.tls_domain == "fourth.example.com"


async def test_failed_create_keeps_the_selected_server_flags_and_kind(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/entry-points",
        ep_form(world, kind="mirror", host="", in_links="", mirror_source_ip="198.51.100.9"),
    )
    assert response.status_code == 422
    page = response.text
    assert selected_option(page, "node_id") == str(world.node_ids["node-2"])
    assert selected_option(page, "kind") == "mirror"
    assert not is_checked(page, "in_links")
    assert is_checked(page, "probe_enabled")
    assert input_value(page, "mirror_source_ip") == "198.51.100.9"


async def test_a_leftover_mirror_ip_on_a_direct_entry_stays_visible_with_its_error(
    ui: Ui, world: World
) -> None:
    response = await ui.post("/entry-points", ep_form(world, mirror_source_ip="198.51.100.9"))
    assert response.status_code == 422
    assert 'class="cat-mirror-only cat-has-error"' in response.text


# --- edit ---------------------------------------------------------------------------------------


async def test_edit_form_is_prefilled(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["mirror"]
    response = await ui.get(f"/entry-points/{entry_id}/edit")
    assert response.status_code == 200
    page = response.text
    assert input_value(page, "label") == "Зеркало 1"
    assert input_value(page, "host") == "mirror1.example.com"
    assert input_value(page, "port") == "443"
    assert input_value(page, "tls_domain") == "a.example.com"
    assert input_value(page, "mirror_source_ip") == "198.51.100.7"
    assert input_value(page, "sort_order") == "20"
    assert selected_option(page, "kind") == "mirror"
    assert selected_option(page, "node_id") == str(world.node_ids["node-1"])
    assert is_checked(page, "in_links")
    assert f'action="/entry-points/{entry_id}"' in page
    assert f'action="/entry-points/{entry_id}/retire"' in page
    assert_no_active_content(page)


async def test_edit_saves_every_field_and_writes_an_audit_row(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["main"]
    response = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(
            world,
            node_id=str(world.node_ids["node-2"]),
            kind="mirror",
            label="Теперь зеркало",
            host="relay.example.com",
            port="8443",
            tls_domain="b.example.com",
            mirror_source_ip="198.51.100.20",
            sort_order="99",
            in_links="",
            probe_enabled="",
        ),
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/entry-points#ep-{entry_id}"
    assert "Точка входа «Теперь зеркало» сохранена." in flash_texts(
        (await ui.follow(response)).text
    )
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert (entry.node_id, entry.kind, entry.label) == (
        world.node_ids["node-2"],
        "mirror",
        "Теперь зеркало",
    )
    assert (entry.host, entry.port, entry.mirror_source_ip) == (
        "relay.example.com",
        8443,
        "198.51.100.20",
    )
    assert (entry.sort_order, entry.in_links, entry.probe_enabled) == (99, False, False)
    (row,) = await audit_rows(ui.env, "entry_point.update")
    assert row.entity_id == entry_id


async def test_edit_switching_a_mirror_to_direct_needs_the_ip_cleared(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["mirror"]
    stale = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(
            world,
            node_id=str(world.node_ids["node-1"]),
            kind="direct",
            label="Зеркало 1",
            host="mirror1.example.com",
            mirror_source_ip="198.51.100.7",
        ),
    )
    assert stale.status_code == 422
    assert_field_error(stale.text, "mirror_source_ip")
    ok = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(
            world,
            node_id=str(world.node_ids["node-1"]),
            kind="direct",
            label="Зеркало 1",
            host="mirror1.example.com",
            mirror_source_ip="",
        ),
    )
    assert ok.status_code == 303
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert (entry.kind, entry.mirror_source_ip) == ("direct", None)


async def test_edit_with_a_blank_sort_order_keeps_it_and_a_no_op_writes_no_audit(
    ui: Ui, world: World
) -> None:
    entry_id = world.entry_ids["main"]
    same = ep_form(
        world,
        node_id=str(world.node_ids["node-1"]),
        label="Основной",
        host="proxy1.example.com",
        tls_domain="a.example.com",
        sort_order="",
    )
    assert (await ui.post(f"/entry-points/{entry_id}", same)).status_code == 303
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.sort_order == 10
    assert await audit_rows(ui.env, "entry_point.update") == []


async def test_edit_to_another_entrys_address_is_refused(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["main"]
    response = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(
            world,
            node_id=str(world.node_ids["node-1"]),
            host="proxy2.example.com",
            tls_domain="b.example.com",
        ),
    )
    assert response.status_code == 422
    assert "Точка входа proxy2.example.com:443 с TLS-доменом b.example.com уже есть" in text_of(
        response.text
    )
    assert input_value(response.text, "host") == "proxy2.example.com"
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.host == "proxy1.example.com"


async def test_failed_edit_shows_the_stored_label_in_the_heading_and_the_typed_one_in_the_field(
    ui: Ui, world: World
) -> None:
    entry_id = world.entry_ids["main"]
    response = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(world, node_id=str(world.node_ids["node-1"]), label="Другое имя", host="bad host"),
    )
    assert response.status_code == 422
    assert input_value(response.text, "label") == "Другое имя"
    assert '<h1 class="h3 mb-3">Основной</h1>' in response.text


@pytest.mark.parametrize("bad_id", ["999999", "abc", "0", "-1", "99999999999999999999", "1.5"])
async def test_unknown_or_malformed_ids_are_a_404(ui: Ui, world: World, bad_id: str) -> None:
    for response in (
        await ui.get(f"/entry-points/{bad_id}/edit"),
        await ui.post(f"/entry-points/{bad_id}", ep_form(world)),
        await ui.post(f"/entry-points/{bad_id}/retire", {"confirm": "1"}),
    ):
        assert response.status_code == 404, (bad_id, response.status_code)
        assert "Точка входа не найдена" in text_of(response.text)


async def test_a_retired_entry_cannot_be_edited(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["second"]
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(s, entry_id, actor="cli", clock=ui.env.clock)
    for response in (
        await ui.get(f"/entry-points/{entry_id}/edit"),
        await ui.post(f"/entry-points/{entry_id}", ep_form(world, label="Воскрес")),
        await ui.post(f"/entry-points/{entry_id}/retire", {"confirm": "1"}),
    ):
        assert response.status_code == 409
        assert "выведена из работы" in text_of(response.text)
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.label == "Второй"


# --- retire -------------------------------------------------------------------------------------


async def test_retire_needs_the_confirmation_checkbox(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["mirror"]
    refused = await ui.post(f"/entry-points/{entry_id}/retire")
    assert refused.status_code == 422
    assert "Отметьте подтверждение" in text_of(refused.text)
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.retired_at is None
    assert await audit_rows(ui.env, "entry_point.retire") == []


async def test_retire_removes_it_from_the_list_links_and_frees_the_address(
    ui: Ui, world: World
) -> None:
    entry_id = world.entry_ids["mirror"]
    response = await ui.post(f"/entry-points/{entry_id}/retire", {"confirm": "1"})
    assert response.status_code == 303
    assert response.headers["location"] == "/entry-points"
    page = (await ui.follow(response)).text
    assert "Точка входа «Зеркало 1» выведена из работы." in flash_texts(page)
    assert "mirror1.example.com" not in page
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.retired_at is not None
    (row,) = await audit_rows(ui.env, "entry_point.retire")
    assert row.entity_id == entry_id
    # the (host, port) is free again
    again = await ui.post(
        "/entry-points",
        ep_form(
            world,
            node_id=str(world.node_ids["node-1"]),
            kind="mirror",
            host="mirror1.example.com",
            mirror_source_ip="198.51.100.7",
        ),
    )
    assert again.status_code == 303


async def test_retire_form_warns_about_the_last_entry_in_links(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/entry-points/{world.entry_ids['main']}/edit")).text
    assert "единственная точка входа в ссылках" not in text_of(page)
    async with write_tx(ui.env.sm) as s:
        for key in ("mirror", "second"):
            await ep_domain.retire_entry_point(
                s, world.entry_ids[key], actor="cli", clock=ui.env.clock
            )
    page = (await ui.get(f"/entry-points/{world.entry_ids['main']}/edit")).text
    assert "единственная точка входа в ссылках" in text_of(page)


# --- reorder ------------------------------------------------------------------------------------


async def test_reorder_route_is_not_swallowed_by_the_id_route(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/entry-points/reorder", {"id": str(world.entry_ids["mirror"]), "direction": "up"}
    )
    assert response.status_code == 303


async def test_move_up_and_down_swaps_neighbours_of_one_server(ui: Ui, world: World) -> None:
    assert await entry_order(ui.env) == ["Основной", "Зеркало 1", "Второй"]
    response = await ui.post(
        "/entry-points/reorder", {"id": str(world.entry_ids["mirror"]), "direction": "up"}
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/entry-points#ep-{world.entry_ids['mirror']}"
    assert await entry_order(ui.env) == ["Зеркало 1", "Основной", "Второй"]
    (row,) = await audit_rows(ui.env, "entry_point.reorder")
    assert row.actor.startswith("admin:")
    back = await ui.post(
        "/entry-points/reorder", {"id": str(world.entry_ids["mirror"]), "direction": "down"}
    )
    assert back.status_code == 303
    assert await entry_order(ui.env) == ["Основной", "Зеркало 1", "Второй"]
    # sort_order values are renumbered 10, 20, 30
    assert [e.sort_order for e in await live_entries(ui)] == [10, 20, 30]


async def test_move_swaps_positions_with_the_same_servers_neighbour_across_other_servers(
    ui: Ui, world: World
) -> None:
    created = await ui.post(
        "/entry-points",
        ep_form(
            world, node_id=str(world.node_ids["node-1"]), label="Третий", host="third.example.com"
        ),
    )
    assert created.status_code == 303
    assert await entry_order(ui.env) == ["Основной", "Зеркало 1", "Второй", "Третий"]
    third = (await live_entries(ui))[-1]
    assert (
        await ui.post("/entry-points/reorder", {"id": str(third.id), "direction": "up"})
    ).status_code == 303
    # "Третий" took the place of "Зеркало 1"; "Второй" (another server) stays where it was
    assert await entry_order(ui.env) == ["Основной", "Третий", "Второй", "Зеркало 1"]


async def test_moving_past_the_edge_of_the_group_changes_nothing_and_says_so(
    ui: Ui, world: World
) -> None:
    for entry_id, direction, word in (
        (world.entry_ids["main"], "up", "первая"),
        (world.entry_ids["mirror"], "down", "последняя"),
        (world.entry_ids["second"], "up", "первая"),
        (world.entry_ids["second"], "down", "последняя"),
    ):
        response = await ui.post(
            "/entry-points/reorder", {"id": str(entry_id), "direction": direction}
        )
        assert response.status_code == 303
        flashes = flash_texts((await ui.follow(response)).text)
        assert f"Эта точка входа уже {word} на своём сервере." in flashes
    assert await entry_order(ui.env) == ["Основной", "Зеркало 1", "Второй"]
    assert await audit_rows(ui.env, "entry_point.reorder") == []


async def test_list_disables_the_arrows_at_the_group_edges(ui: Ui, world: World) -> None:
    page = (await ui.get("/entry-points")).text
    row = lambda key: page.split(f'id="ep-{world.entry_ids[key]}"', 1)[1].split("</tr>", 1)[0]  # noqa: E731
    main, mirror, second = row("main"), row("mirror"), row("second")
    assert main.count(" disabled>") == 1
    assert mirror.count(" disabled>") == 1
    assert second.count(" disabled>") == 2
    # the first arrow of the first entry is the disabled one
    assert main.index("Выше") < main.index(" disabled>") < main.index("Ниже")


@pytest.mark.parametrize("direction", ["", "left", "UP", "up ", "1", "../"])
async def test_reorder_rejects_an_unknown_direction(ui: Ui, world: World, direction: str) -> None:
    response = await ui.post(
        "/entry-points/reorder", {"id": str(world.entry_ids["mirror"]), "direction": direction}
    )
    assert response.status_code == 400
    assert await entry_order(ui.env) == ["Основной", "Зеркало 1", "Второй"]


@pytest.mark.parametrize("bad_id", ["", "abc", "999999", "0", "-3", "99999999999999999999"])
async def test_reorder_rejects_unknown_ids(ui: Ui, world: World, bad_id: str) -> None:
    response = await ui.post("/entry-points/reorder", {"id": bad_id, "direction": "up"})
    assert response.status_code == 404
    assert await entry_order(ui.env) == ["Основной", "Зеркало 1", "Второй"]


async def test_reorder_refuses_a_retired_entry(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["mirror"], actor="cli", clock=ui.env.clock
        )
    response = await ui.post(
        "/entry-points/reorder", {"id": str(world.entry_ids["mirror"]), "direction": "up"}
    )
    assert response.status_code == 409


async def test_reorder_keeps_the_retired_toggle(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["mirror"]), "direction": "up", "retired": "1"},
    )
    assert response.headers["location"] == f"/entry-points?retired=1#ep-{world.entry_ids['mirror']}"


async def test_reorder_works_with_a_retired_entry_in_the_middle(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["mirror"], actor="cli", clock=ui.env.clock
        )
    created = await ui.post(
        "/entry-points",
        ep_form(
            world, node_id=str(world.node_ids["node-1"]), label="Третий", host="third.example.com"
        ),
    )
    assert created.status_code == 303
    third = (await live_entries(ui))[-1]
    assert (
        await ui.post("/entry-points/reorder", {"id": str(third.id), "direction": "up"})
    ).status_code == 303
    # "Третий" took the place of "Основной"; the retired entry does not take part
    assert await entry_order(ui.env) == ["Третий", "Второй", "Основной"]


# --- XSS, CSRF ----------------------------------------------------------------------------------


async def test_xss_in_the_label_is_escaped_everywhere(ui: Ui, world: World) -> None:
    created = await ui.post("/entry-points", ep_form(world, label=XSS[:60], host="x.example.com"))
    assert created.status_code == 303
    after = (await ui.follow(created)).text
    entry = (await live_entries(ui))[-1]
    edit = (await ui.get(f"/entry-points/{entry.id}/edit")).text
    failed = (
        await ui.post(f"/entry-points/{entry.id}", ep_form(world, label=XSS[:60], host="bad host"))
    ).text
    refused = (await ui.post(f"/entry-points/{entry.id}/retire")).text
    shown = (await ui.get("/entry-points?retired=1")).text
    for page in (after, edit, failed, refused, shown):
        assert_no_active_content(page)
        for marker in ESCAPED_MARKERS:
            assert marker not in page
    assert "&lt;script&gt;alert(1)" in after
    retire = await ui.post(f"/entry-points/{entry.id}/retire", {"confirm": "1"})
    page = (await ui.follow(retire)).text
    for marker in ESCAPED_MARKERS:
        assert marker not in page
    assert flash_texts(page) == [f"Точка входа «{XSS[:60]}» выведена из работы."]


@pytest.mark.parametrize("method", ["create", "update", "retire", "reorder"])
async def test_every_post_needs_the_csrf_token(ui: Ui, world: World, method: str) -> None:
    entry_id = world.entry_ids["mirror"]
    requests = {
        "create": ("/entry-points", ep_form(world)),
        "update": (
            f"/entry-points/{entry_id}",
            ep_form(world, label="Взлом", node_id=str(world.node_ids["node-1"])),
        ),
        "retire": (f"/entry-points/{entry_id}/retire", {"confirm": "1"}),
        "reorder": ("/entry-points/reorder", {"id": str(entry_id), "direction": "up"}),
    }
    url, data = requests[method]
    response = await ui.post(url, data, csrf=False)
    assert response.status_code == 403
    wrong = await ui.client.post(url, data={**data, "csrf_token": "x" * 43})
    assert wrong.status_code == 403
    assert await entry_order(ui.env) == ["Основной", "Зеркало 1", "Второй"]
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert (entry.label, entry.retired_at) == ("Зеркало 1", None)
    assert await catalog_audit(ui.env) == []


async def test_no_user_secret_appears_on_any_entry_point_page(ui: Ui, world: World) -> None:
    pages = [
        (await ui.get("/entry-points")).text,
        (await ui.get("/entry-points?retired=1")).text,
        (await ui.get("/entry-points/new")).text,
        (await ui.get(f"/entry-points/{world.entry_ids['main']}/edit")).text,
        (await ui.post("/entry-points", ep_form(world, host=""))).text,
        (await ui.get("/entry-points/999999/edit")).text,
    ]
    for page in pages:
        for secret in ALL_SECRETS:
            assert secret not in page


async def test_an_entry_on_a_removed_server_keeps_that_server_selected(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-2"]
    entry_id = world.entry_ids["second"]
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Node).where(Node.id == node_id).values(status="removed"))
    page = (await ui.get(f"/entry-points/{entry_id}/edit")).text
    assert selected_option(page, "node_id") == str(node_id)
    assert "(удалён)" in text_of(page)
    # saving without touching the server keeps it (and does not move the entry elsewhere)
    ok = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(world, node_id=str(node_id), label="Переименован", host="proxy2.example.com"),
    )
    assert ok.status_code == 303
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert (entry.label, entry.node_id) == ("Переименован", node_id)
    # moving it to a live server is fine
    moved = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(
            world,
            node_id=str(world.node_ids["node-1"]),
            label="Переименован",
            host="proxy2.example.com",
        ),
    )
    assert moved.status_code == 303
    # a removed server is not offered for a new entry
    new_page = (await ui.get("/entry-points/new")).text
    assert "(удалён)" not in text_of(new_page)
    refused = await ui.post("/entry-points", ep_form(world, node_id=str(node_id)))
    assert refused.status_code == 422
    assert_field_error(refused.text, "node_id")


async def test_a_refused_retire_shows_a_banner_at_the_top(ui: Ui, world: World) -> None:
    page = (await ui.post(f"/entry-points/{world.entry_ids['mirror']}/retire")).text
    assert "Точка входа не выведена из работы. Отметьте подтверждение" in text_of(page)
    assert 'href="#retire"' in page
    assert 'id="retire"' in page


async def test_a_broken_row_turns_the_preview_into_an_error_not_a_500(
    ui: Ui, world: World, caplog: pytest.LogCaptureFixture
) -> None:
    from sqlalchemy import text

    async with write_tx(ui.env.sm) as s:
        await s.execute(
            text("UPDATE entry_points SET tls_domain = '' WHERE id = :id"),
            {"id": world.entry_ids["main"]},
        )
    response = await ui.get("/entry-points")
    assert response.status_code == 200
    assert "Не удалось построить пример" in text_of(response.text)
    assert "proxy1.example.com:443" in text_of(response.text)  # the table itself still works
    for secret in ALL_SECRETS:
        assert secret not in response.text
        assert secret not in caplog.text
