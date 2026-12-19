"""expire-sweep against a real local HTTP server: who is disabled, what is counted, no leaks."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.integration.node_helper.fake_api import FakeTelemtApi, write_access, write_root_config
from tests.integration.node_helper.support import NodeRig

NOW = 1_800_000_000


def iso(offset: int) -> str:
    return datetime.fromtimestamp(NOW + offset, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sweep(rig: NodeRig, api: FakeTelemtApi | None, **env: str):  # type: ignore[no-untyped-def]
    extra = {"MTPANEL_NODE_NOW": str(NOW), **env}
    if api is not None:
        extra["MTPANEL_NODE_API_URL"] = api.url
    return rig.run("expire-sweep", **extra)


def counters(stdout: bytes) -> dict[str, int]:
    words = stdout.decode().split()
    assert words[::2] == ["checked", "expired", "disabled", "errors"], stdout
    return dict(zip(words[::2], map(int, words[1::2]), strict=True))


def test_expired_users_are_disabled_and_nobody_else(rig: NodeRig) -> None:
    write_root_config(rig, auth_header="")
    write_access(
        rig,
        {
            "past": iso(-60),
            "past2": iso(-86400 * 30),
            "exact": iso(0),
            "future": iso(+1),
            "far": "9999-12-31T23:59:59Z",
            "off": iso(-100),
            "_probe": iso(-100),
            "quiet": iso(-5),
        },
        enabled={"off": False},
        users=["past", "past2", "exact", "future", "far", "off", "_probe", "quiet", "noexp"],
    )
    with FakeTelemtApi() as api:
        result = sweep(rig, api)
    assert result.returncode == 0, result.stderr
    assert sorted(api.disabled_names) == ["exact", "past", "past2", "quiet"]
    assert counters(result.stdout) == {"checked": 6, "expired": 4, "disabled": 4, "errors": 0}
    assert result.stdout.count(b"\n") == 1
    assert result.stderr == b""


def test_requests_are_post_to_the_disable_endpoint_with_an_empty_body(rig: NodeRig) -> None:
    write_root_config(rig, auth_header="")
    write_access(rig, {"alice": iso(-1)})
    with FakeTelemtApi() as api:
        sweep(rig, api)
    [req] = api.requests
    assert (req["method"], req["path"]) == ("POST", "/v1/users/alice/disable")
    assert req["length"] == 0 and req["body"] == b""
    assert "Authorization" not in req["headers"]  # shadow layout: no auth_header configured


def test_the_authorization_header_is_sent_byte_for_byte(rig: NodeRig) -> None:
    header = "Bearer t0ken-with.odd_chars~=+/"
    write_root_config(rig, auth_header=header)
    write_access(rig, {"alice": iso(-1)})
    with FakeTelemtApi(required_header=header) as api:
        result = sweep(rig, api)
    assert api.requests[0]["auth"] == header
    assert counters(result.stdout)["disabled"] == 1


def test_a_wrong_header_is_a_counted_401_and_exit_0_and_never_printed(rig: NodeRig) -> None:
    secret = "Bearer SUPER-SECRET-HEADER-VALUE"
    write_root_config(rig, auth_header=secret)
    write_access(rig, {"a": iso(-1), "b": iso(-1)})
    with FakeTelemtApi(required_header="something else") as api:
        result = sweep(rig, api)
    assert result.returncode == 0
    assert counters(result.stdout) == {"checked": 2, "expired": 2, "disabled": 0, "errors": 2}
    assert b"http_401=2" in result.stderr
    for stream in (result.stdout, result.stderr):
        assert b"SUPER-SECRET" not in stream


@pytest.mark.parametrize("status", [500, 503, 404, 403, 400, 409])
def test_http_errors_are_counted_not_fatal(rig: NodeRig, status: int) -> None:
    write_root_config(rig)
    write_access(rig, {"bad": iso(-1), "good": iso(-1)})
    with FakeTelemtApi() as api:
        api.status_for["bad"] = status
        result = sweep(rig, api)
    assert result.returncode == 0
    assert counters(result.stdout) == {"checked": 2, "expired": 2, "disabled": 1, "errors": 1}
    assert f"http_{status}=1".encode() in result.stderr
    assert sorted(api.disabled_names) == ["bad", "good"]  # one failing user does not stop the rest


@pytest.mark.parametrize("status", [200, 202])
def test_200_and_202_both_count_as_disabled(rig: NodeRig, status: int) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        api.status_for["a"] = status
        result = sweep(rig, api)
    assert counters(result.stdout)["disabled"] == 1


def test_redirects_are_not_followed(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        api.status_for["a"] = 302
        result = sweep(rig, api)
    assert counters(result.stdout) == {"checked": 1, "expired": 1, "disabled": 0, "errors": 1}
    assert b"http_302=1" in result.stderr
    assert len(api.requests) == 1


def test_connection_refused_is_counted(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1), "b": iso(-1)})
    with FakeTelemtApi() as api:
        url = api.url
    # the server is gone: nothing listens on that port any more
    result = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=url)
    assert result.returncode == 0
    assert counters(result.stdout) == {"checked": 2, "expired": 2, "disabled": 0, "errors": 2}
    assert b"connect=2" in result.stderr


def test_nothing_expired_makes_no_requests(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(+1), "b": iso(+86400)})
    with FakeTelemtApi() as api:
        result = sweep(rig, api)
    assert api.requests == []
    assert counters(result.stdout) == {"checked": 2, "expired": 0, "disabled": 0, "errors": 0}


def test_the_cut_instant_is_exact_one_second_before_and_at(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(0)})
    with FakeTelemtApi() as api:
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW - 1), MTPANEL_NODE_API_URL=api.url)
        assert api.requests == []
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=api.url)
        assert api.disabled_names == ["a"]


GARBAGE = [
    "garbage",
    "",
    "2026-13-45T99:99:99Z",
    "2026-12-31",
    "0",
    "  ",
    "2026-12-31T20:59:00",
    "๑",
]


def test_garbage_expirations_are_per_user_errors_and_do_not_stop_the_sweep(rig: NodeRig) -> None:
    exps = {f"g{i}": g for i, g in enumerate(GARBAGE)}
    exps["good"] = iso(-1)
    exps["number"] = 12345  # type: ignore[assignment]
    write_root_config(rig)
    write_access(rig, exps)
    with FakeTelemtApi() as api:
        result = sweep(rig, api)
    assert result.returncode == 0
    assert api.disabled_names == ["good"]
    c = counters(result.stdout)
    assert c["disabled"] == 1 and c["errors"] == len(GARBAGE) + 1
    assert f"invalid={len(GARBAGE) + 1}".encode() in result.stderr


def test_garbage_in_probe_is_ignored_silently(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"_probe": "garbage", "a": iso(-1)})
    with FakeTelemtApi() as api:
        result = sweep(rig, api)
    assert counters(result.stdout) == {"checked": 1, "expired": 1, "disabled": 1, "errors": 0}


def test_invalid_user_names_never_reach_the_api(rig: NodeRig) -> None:
    names = ["..", ".", "a b", "a/b", "a;b", "a%2fb", "x" * 65, "ünï", "a\\b"]
    write_root_config(rig)
    write_access(rig, {**{n: iso(-1) for n in names}, "ok": iso(-1)})
    with FakeTelemtApi() as api:
        result = sweep(rig, api)
    assert api.disabled_names == ["ok"]
    assert counters(result.stdout) == {
        "checked": len(names) + 1,
        "expired": 1,
        "disabled": 1,
        "errors": len(names),
    }


def test_names_with_dots_dashes_underscores_are_requested_verbatim(rig: NodeRig) -> None:
    names = ["a.b", "a-b", "a_b", "A1", ".hidden", "x" * 64]
    write_root_config(rig)
    write_access(rig, {n: iso(-1) for n in names})
    with FakeTelemtApi() as api:
        sweep(rig, api)
    assert sorted(api.disabled_names) == sorted(names)


def test_users_missing_from_access_users_are_skipped(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"ghost": iso(-1), "real": iso(-1)}, users=["real"])
    with FakeTelemtApi() as api:
        sweep(rig, api)
    assert api.disabled_names == ["real"]


def test_the_api_port_comes_from_server_api_listen(rig: NodeRig) -> None:
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        write_root_config(rig, listen=f"0.0.0.0:{api.port}")
        result = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW))  # no URL override
    assert api.disabled_names == ["a"]
    assert counters(result.stdout)["disabled"] == 1


def test_the_legacy_admin_api_alias_and_ipv6_listen_syntax(rig: NodeRig) -> None:
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        write_root_config(rig, listen=f"[::]:{api.port}", section="server.admin_api")
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW))
    assert api.disabled_names == ["a"]


@pytest.mark.parametrize("listen", ["", "nonsense", "0.0.0.0:0", "0.0.0.0:99999", "0.0.0.0:abc"])
def test_a_bad_listen_value_falls_back_to_port_9091(rig: NodeRig, listen: str) -> None:
    import tomllib

    write_root_config(rig, listen=listen)
    helper_module = __import__("tests.integration.node_helper.support", fromlist=["load_helper"])
    helper = helper_module.load_helper()
    config = tomllib.loads(rig.path("/etc/telemt/telemt.toml").read_text())
    assert helper._api_settings(config) == (9091, "")


def test_no_api_section_at_all_works_without_a_header(rig: NodeRig) -> None:
    write_root_config(rig, auth_header=None)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        result = sweep(rig, api)
    assert api.requests[0]["auth"] is None
    assert counters(result.stdout)["disabled"] == 1


def test_the_loopback_is_the_only_target_without_a_test_override(rig: NodeRig) -> None:
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        write_root_config(rig, listen=f"203.0.113.9:{api.port}")  # a non-loopback listen IP
        rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW))
    assert api.disabled_names == ["a"]  # still 127.0.0.1


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "https://127.0.0.1:1",
        "ftp://127.0.0.1",
        "http://10.0.0.1:9",
        "file:///etc/passwd",
    ],
)
def test_the_test_url_override_accepts_only_http_loopback(rig: NodeRig, url: str) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    result = rig.run("expire-sweep", MTPANEL_NODE_NOW=str(NOW), MTPANEL_NODE_API_URL=url)
    assert result.returncode == 2
    assert b"loopback" in result.stderr


def test_no_proxy_is_used_even_when_the_environment_sets_one(rig: NodeRig) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api, FakeTelemtApi() as proxy:
        result = sweep(
            rig, api, http_proxy=proxy.url, HTTP_PROXY=proxy.url, all_proxy=proxy.url, no_proxy=""
        )
    assert proxy.requests == []
    assert api.disabled_names == ["a"]
    assert counters(result.stdout)["disabled"] == 1


# --- configs that cannot be read ----------------------------------------------------------


def test_missing_root_config_is_a_nonzero_exit(rig: NodeRig) -> None:
    write_access(rig, {"a": iso(-1)})
    result = sweep(rig, None)
    assert result.returncode == 1
    assert b"cannot read the telemt config" in result.stderr
    assert result.stdout == b""


def test_missing_access_toml_is_a_nonzero_exit(rig: NodeRig) -> None:
    write_root_config(rig)
    result = sweep(rig, None)
    assert result.returncode == 1
    assert b"cannot read access.toml" in result.stderr


@pytest.mark.parametrize("bad", [b"[broken", b"\xff\xfe\x00", b"a = 1\na = 2\n"])
def test_unparsable_configs_are_a_nonzero_exit(rig: NodeRig, bad: bytes) -> None:
    write_root_config(rig)
    write_access(rig, {"a": iso(-1)})
    rig.path("/etc/telemt/access/access.toml").write_bytes(bad)
    assert sweep(rig, None).returncode == 1
    write_access(rig, {"a": iso(-1)})
    rig.path("/etc/telemt/telemt.toml").write_bytes(bad)
    assert sweep(rig, None).returncode == 1


def test_symlinked_and_oversized_configs_are_unreadable(rig: NodeRig, tmp_path: Path) -> None:
    write_root_config(rig)
    path = write_access(rig, {"a": iso(-1)})
    real = tmp_path / "real.toml"
    real.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(real)
    assert sweep(rig, None).returncode == 1
    path.unlink()
    path.write_bytes(b"# " + b"x" * (8 * 1024 * 1024 + 1))
    assert sweep(rig, None).returncode == 1


@pytest.mark.parametrize("header", ["bad\nheader", "bad\rheader", "café", "tab\there", "nul\x00x"])
def test_an_unsendable_auth_header_is_a_nonzero_exit_without_printing_it(
    rig: NodeRig, header: str
) -> None:
    write_root_config(rig, auth_header=header)
    write_access(rig, {"a": iso(-1)})
    with FakeTelemtApi() as api:
        result = sweep(rig, api)
    assert result.returncode == 1
    assert api.requests == []
    assert b"auth_header" in result.stderr
    assert header.encode().strip() not in result.stderr or header.strip() == ""
