"""``render_script`` and its helpers: contents, validation, quoting, the nft table."""

# ruff: noqa: S603, S607

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mtpanel.shadow import RenderedScript, ShadowPatchError, render_script
from mtpanel.shadow import script as script_mod
from mtpanel.shadow.script import EXIT_CODES, bash_quote, render_nft_conf
from tests.unit.test_shadow_support import HUB, LEGACY, MIRROR, SECRET, patch

NOW = 1_800_000_000
PROP = settings(
    max_examples=120,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)


def render(**kw: object) -> RenderedScript:
    params: dict[str, object] = {
        "node_name": "node-a",
        "telemt_toml": LEGACY,
        "hub_awg_ip": HUB,
        "mirror_source_ips": (MIRROR,),
        "mirror_listen_port": 8443,
        "stop_units": ("legacy-panel.service", "legacy-notify.timer"),
        "start_units": ("legacy-notify.timer", "legacy-panel.service"),
        "generated_at": NOW,
    }
    params.update(kw)
    return render_script(**params)  # type: ignore[arg-type]


def bash_eval(snippet: str) -> bytes:
    return subprocess.run(
        ["bash", "-c", snippet],
        capture_output=True,
        check=True,
        timeout=30,
    ).stdout


# ---------------------------------------------------------------------------
# What the generator returns
# ---------------------------------------------------------------------------


def test_result_fields_and_digests() -> None:
    r = render()
    expected = patch(LEGACY, (MIRROR,))
    assert r.old_sha256 == expected.old_sha256
    assert r.new_sha256 == expected.new_sha256
    assert r.contains_secrets is True
    assert r.text.startswith("#!/usr/bin/env bash\n")
    assert r.text.endswith('main "$@"\n')
    assert isinstance(r.warnings, list)


def test_repr_never_shows_the_script() -> None:
    r = render()
    assert SECRET not in repr(r)
    assert "alice" not in repr(r)
    assert r.old_sha256 in repr(r)


def test_the_blob_decodes_to_the_patched_file() -> None:
    import base64

    r = render()
    blob = r.text.split("emit_blob() {\n  cat <<'MTPANEL_BLOB_END'\n")[1].split(
        "\nMTPANEL_BLOB_END"
    )[0]
    assert base64.b64decode(blob).decode() == patch(LEGACY, (MIRROR,)).new_text
    assert max(len(line) for line in blob.split("\n")) <= 76


def test_secrets_are_only_inside_the_encoded_blob() -> None:
    r = render()
    assert SECRET not in r.text  # base64 hides the plain text, the header warns about it
    assert "CONTAINS USER SECRETS" in r.text
    assert "0600" in r.text.split("set -euo pipefail")[0]


def test_no_placeholder_is_left_over() -> None:
    assert re.findall(r"@@[A-Z_]+@@", render().text) == []


def test_header_documents_every_exit_code() -> None:
    head = render().text.split("set -euo pipefail")[0]
    for code, meaning in EXIT_CODES.items():
        assert re.search(rf"^#\s+{code}\s", head, re.MULTILINE), code
        assert meaning
    assert sorted(EXIT_CODES) == [0, 1, 2, 3, 4, 5]


def test_generated_at_accepts_an_int_and_an_aware_datetime() -> None:
    a = render(generated_at=NOW).text
    b = render(generated_at=datetime.fromtimestamp(NOW, UTC)).text
    c = render(generated_at=datetime.fromtimestamp(NOW, timezone(timedelta(hours=3)))).text
    assert a == b == c
    assert "generated:  2027-01-15T08:00:00Z" in a


@pytest.mark.parametrize("bad", [datetime(2027, 1, 1), True, "2027", 1.5])
def test_bad_generated_at_is_refused(bad: object) -> None:
    with pytest.raises((ValueError, TypeError)):
        render(generated_at=bad)


def test_same_inputs_give_the_same_script() -> None:
    assert render().text == render().text


def test_script_parses_with_bash_n() -> None:
    assert subprocess.run(["bash", "-n", "-c", render().text], check=False).returncode == 0


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck is not installed")
def test_script_is_shellcheck_clean() -> None:  # pragma: no cover - depends on the environment
    r = subprocess.run(
        ["shellcheck", "-S", "warning", "-s", "bash", "-"],
        input=render().text,
        text=True,
        check=False,
        capture_output=True,
    )
    assert r.returncode == 0, r.stdout


# ---------------------------------------------------------------------------
# Warnings
# ---------------------------------------------------------------------------


def test_patch_warnings_are_passed_through() -> None:
    r = render(mirror_source_ips=())
    assert any("no mirror entry points" in w for w in r.warnings)


def test_journal_reminder_without_the_flag() -> None:
    r = render()
    assert any("legacy journals still contain all the links" in w for w in r.warnings)
    assert "journalctl --rotate && journalctl --vacuum-time=1s" in " ".join(r.warnings)


def test_journal_warning_with_the_flag() -> None:
    r = render(vacuum_journal=True)
    assert any("deletes ALL journal history" in w for w in r.warnings)
    assert not any("still contain" in w for w in r.warnings)
    assert "readonly VACUUM_JOURNAL=1" in r.text
    assert "readonly VACUUM_JOURNAL=0" in render().text


def test_unstarted_units_are_reported() -> None:
    r = render(stop_units=("a.service", "b.timer"), start_units=("b.timer",))
    assert any("never started again" in w and "a.service" in w for w in r.warnings)
    assert not any("never started again" in w for w in render().warnings)


def test_noop_patch_is_reported() -> None:
    patched = patch(LEGACY, (MIRROR,)).new_text
    r = render(telemt_toml=patched)
    assert r.old_sha256 == r.new_sha256
    assert any("already holds every shadow setting" in w for w in r.warnings)


def test_warnings_never_contain_secrets() -> None:
    r = render(telemt_toml=LEGACY + f'\n[access.user_ad_tags]\nalice = "{SECRET}"\n')
    assert SECRET not in " ".join(r.warnings)


def test_unpatchable_file_is_refused_without_quoting_it() -> None:
    bad = LEGACY.replace("[server.api]\n", f'[server.api]\nauth_header = "{SECRET}"\n')
    with pytest.raises(ShadowPatchError) as exc:
        render(telemt_toml=bad)
    assert SECRET not in str(exc.value)


# ---------------------------------------------------------------------------
# Validation of everything that reaches bash
# ---------------------------------------------------------------------------

BAD_UNITS = [
    "",
    "x",
    "x.sh",
    ".service",
    "-x.service",
    "a b.service",
    "a;b.service",
    "a$(id).service",
    "a`id`.service",
    "a'b.service",
    'a"b.service',
    "a\nb.service",
    "a|b.service",
    "a&b.service",
    "a>b.service",
    "a/b.service",
    "тест.service",
    "a.service ",
    " a.service",
]


@pytest.mark.parametrize("unit", BAD_UNITS)
@pytest.mark.parametrize("field", ["stop_units", "start_units"])
def test_hostile_unit_names_are_refused(field: str, unit: str) -> None:
    with pytest.raises(ValueError, match="valid systemd unit name"):
        render(**{field: ("ok.service", unit)})


@pytest.mark.parametrize("unit", [*BAD_UNITS, "a\\x2db.service"])
def test_hostile_telemt_unit_is_refused(unit: str) -> None:
    with pytest.raises(ValueError, match="valid systemd unit name"):
        render(telemt_unit=unit)


@pytest.mark.parametrize(
    "unit",
    [
        "a.service",
        "a-b_c.timer",
        "a@b.service",
        "a:b.mount",
        "x.path",
        "a.b.c.socket",
        "a\\x2db.timer",
    ],
)
def test_valid_unit_names_are_accepted_and_quoted(unit: str) -> None:
    r = render(stop_units=(unit,), start_units=(unit,))
    assert subprocess.run(["bash", "-n", "-c", r.text], check=False).returncode == 0
    out = bash_eval(r.text.rsplit('main "$@"', 1)[0] + '\nprintf "%s" "${STOP_UNITS[0]}"')
    assert out.decode() == unit


def test_one_string_instead_of_a_sequence_is_refused() -> None:
    with pytest.raises(TypeError):
        render(stop_units="a.service")


@pytest.mark.parametrize(
    "path",
    [
        "",
        "etc/telemt.toml",
        "/etc/telemt.toml/",
        "/etc/a\nb.toml",
        "/etc/a\x00b",
        "/etc/a\x1bb",
        "/etc/a\x7fb",
    ],
)
def test_bad_config_paths_are_refused(path: str) -> None:
    with pytest.raises(ValueError, match="absolute path"):
        render(config_path=path)


@pytest.mark.parametrize("name", ["", "   ", "a\x00b"])
def test_bad_node_names_are_refused(name: str) -> None:
    with pytest.raises(ValueError, match="node_name"):
        render(node_name=name)


@pytest.mark.parametrize("port", [0, 65536, -5, True, "9091"])
def test_bad_ports_are_refused(port: object) -> None:
    with pytest.raises(ValueError, match="port"):
        render(api_port=port)
    with pytest.raises(ValueError, match="port"):
        render(mirror_listen_port=port)


@pytest.mark.parametrize(("api", "mirror"), [(1, 65535), (65535, 1), (9091, 8443)])
def test_port_boundaries_are_accepted(api: int, mirror: int) -> None:
    toml = LEGACY.replace("9091", str(api))
    r = render(api_port=api, mirror_listen_port=mirror, telemt_toml=toml)
    assert f"readonly API_PORT={api}" in r.text
    assert f"tcp dport {mirror} ip saddr" in r.text


@pytest.mark.parametrize("iface", ["", "a b", "a;b", "a" * 16, "-a", "a\nb", "a/b"])
def test_bad_interface_names_are_refused(iface: str) -> None:
    with pytest.raises(ValueError, match="interface"):
        render(awg_iface=iface)


def test_unit_name_boundary() -> None:
    ok = "a" * (255 - len(".service")) + ".service"
    render(stop_units=(ok,), start_units=(ok,))
    with pytest.raises(ValueError, match="valid systemd unit name"):
        render(stop_units=("a" + ok,), start_units=())


# ---------------------------------------------------------------------------
# Quoting: no value can escape
# ---------------------------------------------------------------------------

TEXTS = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"), max_size=40
)


@given(st.lists(TEXTS, min_size=1, max_size=8))
@PROP
def test_bash_quote_round_trips_any_text(values: list[str]) -> None:
    snippet = "printf '%s\\0' " + " ".join(bash_quote(v) for v in values)
    assert bash_eval(snippet).split(b"\x00")[:-1] == [v.encode() for v in values]


@pytest.mark.parametrize(
    "value",
    [
        "",
        "'",
        "''",
        "\\",
        "$(id)",
        "`id`",
        "a b",
        "a\nb",
        "\n",
        "a'b\"c",
        "${HOME}",
        "*",
        "~",
        "!x",
        ";",
        "&&",
        "|",
        "--",
        "-n",
        "\t",
        "\x1b[31m",
    ],
)
def test_bash_quote_on_dangerous_values(value: str) -> None:
    assert bash_eval(f"printf '%s' {bash_quote(value)}").decode() == value


def test_bash_quote_rejects_nul() -> None:
    with pytest.raises(ValueError, match="NUL"):
        bash_quote("a\x00b")


def harness(text: str, expr: str) -> bytes:
    """Run the top-level assignments of the script (not ``main``) and print ``expr``."""
    body = text.rsplit('main "$@"', 1)[0]
    return bash_eval(body + f"\nprintf '%s' {expr}")


@given(TEXTS.filter(lambda t: t.strip() != ""))
@PROP
def test_no_node_name_escapes_its_quotes(name: str) -> None:
    r = render(node_name=name)
    assert harness(r.text, '"$NODE_NAME"') == name.strip().encode()
    head = r.text.split("set -euo pipefail")[0]
    assert len([ln for ln in head.split("\n") if not ln.startswith("#")]) == 1  # only the shebang


@given(
    st.text(
        alphabet=st.characters(blacklist_categories=("Cs", "Cc"), blacklist_characters="\x00\x7f"),
        min_size=1,
        max_size=40,
    ).filter(lambda t: not t.endswith("/"))
)
@PROP
def test_no_config_path_escapes_its_quotes(tail: str) -> None:
    path = "/" + tail
    r = render(config_path=path)
    assert harness(r.text, '"$CONFIG_REAL"') == path.encode()
    assert harness(r.text, '"$CONFIG"') == path.encode()


def test_prefix_is_applied_to_every_file_path() -> None:
    out = harness(render().text, '"$CONFIG|$DROPIN|$NFT_CONF|$NFT_UNIT_FILE"').decode()
    assert (
        out == "/etc/telemt.toml|"
        "/etc/systemd/system/telemt.service.d/90-mtpanel-shadow.conf|"
        "/etc/mtpanel-node/nft.conf|/etc/systemd/system/mtpanel-nft.service"
    )


def test_template_and_renderer_must_agree(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(script_mod, "_template", lambda: "@@NODE_NAME@@ @@UNKNOWN@@")
    with pytest.raises(RuntimeError, match="placeholders differ"):
        render()


def test_template_is_packaged() -> None:
    from importlib import resources

    names = {p.name for p in resources.files("mtpanel.shadow").joinpath("templates").iterdir()}
    assert "legacy-shadow.sh.tmpl" in names


# ---------------------------------------------------------------------------
# The nft table
# ---------------------------------------------------------------------------


def nft(mirrors: tuple[str, ...] = (f"{MIRROR}/32",), **kw: object) -> str:
    params: dict[str, object] = {
        "hub_awg_ip": HUB,
        "api_port": 9091,
        "mirror_cidrs": mirrors,
        "mirror_port": 8443,
    }
    params.update(kw)
    return render_nft_conf(**params)  # type: ignore[arg-type]


def test_nft_table_matches_design_1_4() -> None:
    conf = nft()
    assert conf.splitlines()[3:] == [
        "table inet mtpanel {}",
        "flush table inet mtpanel",
        "table inet mtpanel {",
        "\tchain input {",
        "\t\ttype filter hook input priority 0; policy accept;",
        '\t\ttcp dport 9091 iifname != { "lo", "awg0" } drop',
        '\t\ttcp dport 9091 iifname "awg0" ip saddr != 10.66.0.1 drop',
        "\t\ttcp dport 8443 ip saddr != { 203.0.113.7 } drop",
        "\t\tmeta nfproto ipv6 tcp dport 8443 drop",
        "\t}",
        "}",
    ]


def test_nft_without_mirrors_has_no_mirror_rule() -> None:
    conf = nft(())
    assert "8443" not in conf
    assert conf.count("drop") == 2


def test_nft_mirror_families() -> None:
    both = nft((f"{MIRROR}/32", "198.51.100.1/32", "2001:db8::7/128"))
    assert "ip saddr != { 203.0.113.7, 198.51.100.1 } drop" in both
    assert "ip6 saddr != { 2001:db8::7 } drop" in both
    v6 = nft(("2001:db8::7/128",))
    assert "meta nfproto ipv4 tcp dport 8443 drop" in v6
    assert "ip6 saddr != { 2001:db8::7 } drop" in v6


def test_nft_never_mentions_ssh_or_the_shared_config() -> None:
    conf = nft()
    assert "22" not in re.sub(r"2001|203|10\.66", "", conf).replace("priority 0", "")
    assert "nftables.conf" not in conf
    assert "delete" not in conf
    assert "flush ruleset" not in conf


def test_nft_custom_ports_and_interface() -> None:
    conf = nft(api_port=19091, mirror_port=9443, awg_iface="wg9")
    assert 'tcp dport 19091 iifname != { "lo", "wg9" } drop' in conf
    assert "tcp dport 9443 ip saddr" in conf


@pytest.mark.parametrize("bad", ["", "x", "10.66.0.256", "::1"])
def test_nft_bad_hub_is_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="hub_awg_ip"):
        nft(hub_awg_ip=bad)


def _nft_works() -> bool:
    exe = shutil.which("nft") or "/usr/sbin/nft"
    if not Path(exe).exists():
        return False
    probe = subprocess.run(
        [exe, "-c", "-f", "-"],
        input="table inet probe_mtpanel {}\n",
        text=True,
        check=False,
        capture_output=True,
    )
    return probe.returncode == 0


@pytest.mark.skipif(not _nft_works(), reason="no usable nft binary")
@pytest.mark.parametrize(
    "mirrors",
    [
        (),
        (f"{MIRROR}/32",),
        ("2001:db8::7/128",),
        (f"{MIRROR}/32", "198.51.100.1/32", "2001:db8::7/128"),
    ],
    ids=["none", "v4", "v6", "both"],
)
def test_nft_conf_is_valid_for_the_real_nft(mirrors: tuple[str, ...], tmp_path: Path) -> None:
    exe = shutil.which("nft") or "/usr/sbin/nft"
    conf = tmp_path / "nft.conf"
    conf.write_text(nft(mirrors) + "\n")
    r = subprocess.run([exe, "-c", "-f", str(conf)], check=False, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
