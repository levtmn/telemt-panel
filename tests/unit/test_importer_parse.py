"""Parsers of the legacy files (telemt.toml, users_meta.json, the notification log, config.toml)."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
import tomlkit
from tomlkit.exceptions import TOMLKitError

from mtpanel.importer import legacy as legacy_mod
from mtpanel.importer.legacy import (
    LegacyParseError,
    load_legacy,
    parse_legacy_config,
    parse_notification_log,
    parse_telemt_toml,
    parse_users_meta,
    safe_name,
)
from mtpanel.timeutil import expiry_ts
from tests.unit.test_importer_support import (
    FIXTURE_SECRETS,
    FIXTURES,
    SECRET_A,
    load_main,
    load_text,
    telemt_text,
)

# --- telemt.toml ---------------------------------------------------------------------------


def _users() -> dict[str, legacy_mod.LegacyUser]:
    users, _ = parse_telemt_toml(FIXTURES / "telemt.toml")
    return {u.username: u for u in users}


def test_users_come_in_file_order_with_valid_and_invalid_secrets() -> None:
    users, _ = parse_telemt_toml(FIXTURES / "telemt.toml")
    names = [u.username for u in users]
    assert names[:5] == ["alice", "bob", "carol", "dave", "erin"]
    assert len(names) == 17
    by = {u.username: u for u in users}
    assert by["alice"].secret == SECRET_A
    assert by["judy"].secret == "ABCDEF0123456789ABCDEF0123456789"  # case kept
    assert by["grace"].secret is None
    assert by["grace"].secret_problem == "secret is not 32 hexadecimal characters (length 25)"
    assert by["ken"].secret is None
    assert "length 31" in str(by["ken"].secret_problem)


def test_a_malformed_secret_is_never_carried_or_echoed() -> None:
    by = _users()
    for name in ("grace", "ken"):
        user = by[name]
        assert user.secret is None
        assert "zzzz" not in repr(user)
        assert "0123456789abcde" not in repr(user)
        assert "zzzz" not in str(user.secret_problem)


def test_repr_of_users_never_contains_a_secret() -> None:
    for user in _users().values():
        text = repr(user)
        for secret in FIXTURE_SECRETS:
            assert secret not in text


def test_string_expiry_is_parsed_to_the_moment() -> None:
    expiry = _users()["alice"].expires
    assert expiry is not None
    assert expiry.source == "string"
    assert expiry.raw == "2026-06-30T20:59:00Z"
    assert expiry.moment == expiry_ts(date(2026, 6, 30))
    assert expiry.problem is None
    assert not expiry.assumed_utc


def test_toml_datetime_expiry_is_accepted_and_equals_the_string_form() -> None:
    expiry = _users()["bob"].expires
    assert expiry is not None
    assert expiry.source == "datetime"
    assert expiry.moment == expiry_ts(date(2026, 7, 31))
    assert not expiry.assumed_utc


def test_a_non_standard_moment_is_kept_exactly() -> None:
    expiry = _users()["carol"].expires
    assert expiry is not None
    assert expiry.moment == 1778835600  # 2026-05-15T09:00:00Z, not 23:59 Moscow


def test_a_local_datetime_is_taken_as_utc_and_flagged() -> None:
    expiry = _users()["olivia"].expires
    assert expiry is not None
    assert expiry.moment == expiry_ts(date(2026, 9, 1))
    assert expiry.assumed_utc


@pytest.mark.parametrize(
    ("username", "fragment"),
    [("mallory", "not an RFC 3339"), ("niaj", "date without a time")],
)
def test_unparsable_expiries_are_recorded_as_problems(username: str, fragment: str) -> None:
    expiry = _users()[username].expires
    assert expiry is not None
    assert expiry.moment is None
    assert fragment in str(expiry.problem)


def test_a_user_without_an_expiry_has_none() -> None:
    assert _users()["dave"].expires is None


def test_an_empty_string_expiry_means_no_expiry_like_in_v1(tmp_path: Path) -> None:
    legacy = load_text(
        tmp_path,
        '[access.users]\nalice = "' + SECRET_A + '"\n[access.user_expirations]\nalice = ""\n',
    )
    assert legacy.users[0].expires is None


@pytest.mark.parametrize("blanks", ["  ", "\\t", "\\n", " \\u00a0 "])
def test_a_string_of_blanks_is_not_an_empty_expiry(tmp_path: Path, blanks: str) -> None:
    """``if exp_str:`` is true for it in v1: it is a value that cannot be parsed, not "no expiry".

    Importing it as "no expiry" would silently grant unlimited access on garbage.
    """
    legacy = load_text(
        tmp_path,
        '[access.users]\nalice = "'
        + SECRET_A
        + '"\n[access.user_expirations]\nalice = "'
        + blanks
        + '"\n',
    )
    expiry = legacy.users[0].expires
    assert expiry is not None
    assert expiry.moment is None
    assert "not an RFC 3339 timestamp" in str(expiry.problem)


def test_an_expiry_of_a_wrong_type_is_a_problem(tmp_path: Path) -> None:
    legacy = load_text(
        tmp_path,
        '[access.users]\nalice = "' + SECRET_A + '"\n[access.user_expirations]\nalice = 20260630\n',
    )
    expiry = legacy.users[0].expires
    assert expiry is not None
    assert expiry.moment is None
    assert "unsupported value type int" in str(expiry.problem)


def test_enabled_flag_and_its_problems(tmp_path: Path) -> None:
    by = _users()
    assert by["ivan"].enabled is False
    assert by["alice"].enabled is True  # `true` is the same as no entry
    assert by["bob"].enabled is True
    legacy = load_text(
        tmp_path,
        f'[access.users]\nalice = "{SECRET_A}"\n[access.user_enabled]\nalice = "no"\n',
    )
    assert legacy.users[0].enabled_problem == "user_enabled is not a boolean (found str)"


def test_per_user_limits_are_detected_and_zeros_ignored() -> None:
    by = _users()
    assert by["alice"].limits == ("user_max_tcp_conns", "user_ad_tags")
    assert by["bob"].limits == ("user_max_unique_ips", "user_data_quota", "user_rate_limits")
    assert by["frank"].limits == ()  # user_max_tcp_conns = 0 means "no limit"
    assert by["carol"].limits == ()


def test_access_info_reports_limits_unknown_keys_and_orphans() -> None:
    _, info = parse_telemt_toml(FIXTURES / "telemt.toml")
    assert info.limit_counts == {
        "user_max_tcp_conns": 1,
        "user_max_unique_ips": 1,
        "user_data_quota": 1,
        "user_rate_limits": 1,
        "user_ad_tags": 1,
    }
    assert info.global_limits == ()  # both *_global_each are 0
    assert info.other_access_keys == (
        "user_max_unique_ips_mode",
        "user_max_unique_ips_window_secs",
        "user_source_deny",
    )
    assert info.other_sections == ("general", "server", "censorship")
    assert info.orphans == {"user_expirations": ("zed",)}


def test_a_non_zero_global_limit_is_reported(tmp_path: Path) -> None:
    body = (
        "[access]\nuser_max_tcp_conns_global_each = 5\nuser_max_unique_ips_global_each = 0\n"
        + telemt_text({"alice": SECRET_A})
    )
    legacy = load_text(tmp_path, body)
    assert legacy.access.global_limits == (("user_max_tcp_conns_global_each", "5"),)


@pytest.mark.parametrize(
    ("table", "value", "expected"),
    [
        ("user_max_tcp_conns", "0", ()),
        ("user_max_tcp_conns", "4", ("user_max_tcp_conns",)),
        ("user_max_unique_ips", '"x"', ("user_max_unique_ips",)),  # not a number: be cautious
        ("user_data_quota", "0", ()),
        ("user_rate_limits", "{ up_bps = 0, down_bps = 0 }", ()),
        ("user_rate_limits", "{ up_bps = 0, down_bps = 9 }", ("user_rate_limits",)),
        ("user_ad_tags", '""', ()),
        ("user_ad_tags", '"cafebabecafebabecafebabecafebabe"', ("user_ad_tags",)),
    ],
)
def test_limit_detection_per_table(
    tmp_path: Path, table: str, value: str, expected: tuple[str, ...]
) -> None:
    body = telemt_text({"alice": SECRET_A}) + f"[access.{table}]\nalice = {value}\n"
    assert load_text(tmp_path, body).users[0].limits == expected


def test_a_dotted_unquoted_key_becomes_a_user_with_a_problem(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, '[access.users]\na.b = "' + SECRET_A + '"\n')
    (user,) = legacy.users
    assert user.username == "a"
    assert user.secret is None
    assert user.secret_problem == "secret is not a string (found dict)"


def test_empty_file_and_missing_access_give_no_users(tmp_path: Path) -> None:
    (tmp_path / "e.toml").write_text("", encoding="utf-8")
    users, info = parse_telemt_toml(tmp_path / "e.toml")
    assert users == ()
    assert info.limit_counts == {}
    (tmp_path / "o.toml").write_text("[general]\nx = 1\n", encoding="utf-8")
    users, info = parse_telemt_toml(tmp_path / "o.toml")
    assert users == ()
    assert info.other_sections == ("general",)


def test_invalid_toml_is_a_parse_error_that_does_not_echo_content(tmp_path: Path) -> None:
    path = tmp_path / "telemt.toml"
    path.write_text(f'[access.users]\nalice = "{SECRET_A}\n', encoding="utf-8")
    with pytest.raises(LegacyParseError) as info:
        parse_telemt_toml(path)
    assert "line 2" in info.value.message
    assert SECRET_A not in str(info.value)
    assert info.value.path == str(path)


@pytest.mark.parametrize(
    "body",
    ['access = "x"\n', '[access]\nusers = "x"\n', "[access]\nuser_expirations = 3\n"],
)
def test_tables_of_the_wrong_shape_are_parse_errors(tmp_path: Path, body: str) -> None:
    path = tmp_path / "telemt.toml"
    path.write_text(body, encoding="utf-8")
    with pytest.raises(LegacyParseError, match="must be a table"):
        parse_telemt_toml(path)


def test_missing_file_directory_binary_and_huge_files_are_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(LegacyParseError, match="file not found"):
        parse_telemt_toml(tmp_path / "nope.toml")
    with pytest.raises(LegacyParseError, match="not a regular file"):
        parse_telemt_toml(tmp_path)
    binary = tmp_path / "bin.toml"
    binary.write_bytes(b"[access]\n\xff\xfe\n")
    with pytest.raises(LegacyParseError, match="not valid UTF-8"):
        parse_telemt_toml(binary)
    big = tmp_path / "big.toml"
    big.write_text("[access]\n", encoding="utf-8")
    monkeypatch.setattr(legacy_mod, "MAX_FILE_BYTES", 4)
    with pytest.raises(LegacyParseError, match="too large"):
        parse_telemt_toml(big)


# --- users_meta.json -----------------------------------------------------------------------


def test_users_meta_fixture() -> None:
    meta = parse_users_meta(FIXTURES / "users_meta.fixture.json")
    assert meta.present
    assert set(meta.users) == {
        "alice",
        "bob",
        "carol",
        "dave",
        "erin",
        "ivan",
        "judy",
        "olivia",
        "ghost",
    }
    assert meta.template_names == ("1day", "expired", "renewed")
    alice = meta.users["alice"]
    assert alice.email == "alice@example.com"
    assert alice.notify is True
    assert alice.peak_ips == 3
    assert alice.peak_at == 1772359200  # 2026-03-01T10:00:00Z
    assert alice.has_last_seen
    assert alice.sent_flags == ()
    assert meta.users["bob"].email is None  # "" in v1 means "no address"
    assert meta.users["bob"].sent_flags == ("sent_1day_user",)
    assert meta.users["erin"].sent_flags == (
        "sent_1day_user",
        "sent_1day_admin",
        "sent_expired_user",
        "sent_expired_admin",
    )
    assert meta.users["carol"].unknown_keys == ("nickname",)
    assert meta.users["olivia"].peak_ips is None
    assert meta.users["olivia"].problems == ("max_active_ips is not a non-negative integer",)


def test_users_meta_missing_file_or_none_is_fine(tmp_path: Path) -> None:
    for source in (None, tmp_path / "absent.json"):
        meta = parse_users_meta(source)
        assert not meta.present
        assert meta.users == {}


def test_users_meta_optional_profile_keys_are_accepted(tmp_path: Path) -> None:
    path = tmp_path / "m.json"
    path.write_text(
        json.dumps(
            {"users": {"alice": {"display_name": " Alice A ", "category": "friends", "notes": "n"}}}
        ),
        encoding="utf-8",
    )
    record = parse_users_meta(path).users["alice"]
    assert (record.display_name, record.category, record.notes) == ("Alice A", "friends", "n")
    assert record.notify is False  # the v1 default


@pytest.mark.parametrize(
    ("record", "problem"),
    [
        ({"max_active_ips": True}, "max_active_ips is not a non-negative integer"),
        ({"max_active_ips": -2}, "max_active_ips is not a non-negative integer"),
        ({"max_active_ips_at": "yesterday"}, "max_active_ips_at is not an RFC 3339 timestamp"),
        ({"max_active_ips_at": 5}, "max_active_ips_at is not an RFC 3339 timestamp"),
        ({"notify": "yes"}, "notify is not a boolean"),
        ({"email": 7}, "email is not a string"),
        ("not an object", "record is not an object"),
    ],
)
def test_users_meta_field_problems_are_recorded_not_fatal(
    tmp_path: Path, record: object, problem: str
) -> None:
    path = tmp_path / "m.json"
    path.write_text(json.dumps({"users": {"alice": record}}), encoding="utf-8")
    assert parse_users_meta(path).users["alice"].problems == (problem,)


def test_users_meta_peak_is_bounded_so_that_it_always_fits_the_database(tmp_path: Path) -> None:
    """JSON integers have no bound; a 64-bit overflow would only show during the sync."""
    path = tmp_path / "m.json"
    top = legacy_mod.MAX_PEAK_IPS
    records = {
        "ok": {"max_active_ips": top},
        "one_too_many": {"max_active_ips": top + 1},
        "huge": {"max_active_ips": 10**30},
        "int64": {"max_active_ips": 2**63},
    }
    path.write_text(json.dumps({"users": records}), encoding="utf-8")
    users = parse_users_meta(path).users
    assert users["ok"].peak_ips == top
    assert users["ok"].problems == ()
    for name in ("one_too_many", "huge", "int64"):
        assert users[name].peak_ips is None
        assert users[name].problems == (f"max_active_ips is larger than {top}",)


def test_users_meta_zero_peak_means_none(tmp_path: Path) -> None:
    path = tmp_path / "m.json"
    path.write_text(json.dumps({"users": {"alice": {"max_active_ips": 0}}}), encoding="utf-8")
    assert parse_users_meta(path).users["alice"].peak_ips is None


def test_users_meta_unknown_top_level_keys_are_reported(tmp_path: Path) -> None:
    path = tmp_path / "m.json"
    path.write_text(json.dumps({"users": {}, "templates": {}, "extra": 1}), encoding="utf-8")
    assert parse_users_meta(path).unknown_top_level == ("extra",)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("{not json", "invalid JSON at line 1"),
        ("[1, 2]", "top level must be a JSON object"),
        ('{"users": []}', "'users' must be a JSON object"),
        ("", "invalid JSON"),
    ],
)
def test_users_meta_parse_errors(tmp_path: Path, body: str, message: str) -> None:
    path = tmp_path / "m.json"
    path.write_text(body, encoding="utf-8")
    with pytest.raises(LegacyParseError, match=message):
        parse_users_meta(path)


# --- notification_log.jsonl ------------------------------------------------------------------


def test_notification_log_counts_per_user_and_kind() -> None:
    log = parse_notification_log(FIXTURES / "notification_log.fixture.jsonl")
    assert log.present
    assert log.entries == 6
    assert log.malformed_lines == 2  # a text line and a JSON list; the blank line is ignored
    assert log.by_user == {"erin": 4, "alice": 1, "ghost": 1}
    assert log.by_kind["renewed/sent"] == 2
    assert log.by_kind["expired_admin/error"] == 1
    assert log.first_ts == 1764406803  # 2025-11-29T09:00:03Z
    assert log.last_ts == 1770811200  # 2026-02-11T12:00:00Z
    assert "@" not in repr(log)  # no e-mail address is kept


def test_notification_log_missing_or_none_is_empty(tmp_path: Path) -> None:
    for source in (None, tmp_path / "absent.jsonl"):
        log = parse_notification_log(source)
        assert not log.present
        assert log.entries == 0


def test_notification_log_tolerates_odd_lines(tmp_path: Path) -> None:
    path = tmp_path / "log.jsonl"
    lines = [
        json.dumps({"user": "alice", "type": "x" * 100, "status": "sent\x1b[31m"}),
        json.dumps({"user": 5, "type": "t", "status": "s"}),  # user is not a string
        json.dumps({"user": "u v", "type": "t", "status": "s", "ts": "bogus"}),
        "",
        "{broken",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log = parse_notification_log(path)
    assert log.entries == 2
    assert log.malformed_lines == 2
    assert log.by_kind == {"other/other": 1, "t/s": 1}  # odd labels are normalised
    assert log.by_user["u v"] == 1  # U+2028 inside a string does not split the line
    assert (log.first_ts, log.last_ts) == (None, None)


# --- config.toml -----------------------------------------------------------------------------


def test_config_links_are_parsed_verbatim() -> None:
    config = parse_legacy_config(FIXTURES / "config.fixture.toml")
    assert [(k.index, k.label, k.server, k.domain, k.port) for k in config.links] == [
        (0, "primary - direct", "203.0.113.10", "a.example.com", 443),
        (1, "primary - via front", "203.0.113.20", "a.example.com", 443),
        (2, "reserve - direct", "198.51.100.10", "b.example.com", 443),
        (3, "reserve - via front", "198.51.100.20", "c.example.com", 8443),
    ]
    assert not config.links_defaulted
    assert config.telemt_config_path == "/etc/telemt.toml"
    assert config.telemt_service_name == "telemt"
    assert config.telemt_api_url == "http://127.0.0.1:9091"


def test_config_secrets_are_never_read_into_the_result() -> None:
    config = parse_legacy_config(FIXTURES / "config.fixture.toml")
    text = repr(config)
    for secret in FIXTURE_SECRETS:
        assert secret not in text
    assert "reserve.example.net" not in text  # values of unknown keys are not kept either
    assert config.reported_only == (
        "[admin] (not imported)",
        "[app] (not imported)",
        "[smtp] (not imported)",
        "[notify] (not imported)",
        "[ssh] keys: host, key_path, user (not imported)",
        "[telemt] secondary_host (not imported)",
    )


def test_config_without_links_is_flagged(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text('[telemt]\nconfig_path = "/etc/telemt.toml"\n', encoding="utf-8")
    config = parse_legacy_config(path)
    assert config.links == ()
    assert config.links_defaulted


def test_config_port_may_be_a_numeric_string_like_in_v1(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text(
        '[[links]]\nlabel = "a"\nserver = "s.example.com"\ndomain = "d.example.com"\n'
        'port = "8443"\n',
        encoding="utf-8",
    )
    assert parse_legacy_config(path).links[0].port == 8443


def test_config_link_extra_keys_are_reported_by_name(tmp_path: Path) -> None:
    path = tmp_path / "c.toml"
    path.write_text(
        '[[links]]\nlabel = "a"\nserver = "s"\ndomain = "d"\ncomment = "hi"\n', encoding="utf-8"
    )
    assert parse_legacy_config(path).reported_only == ("[[links]] #1 extra keys: comment",)


@pytest.mark.parametrize(
    ("link", "message"),
    [
        ('server = "s"\ndomain = "d"', "'label' must be a non-empty string"),
        ('label = "a"\ndomain = "d"', "'server' must be a non-empty string"),
        ('label = "a"\nserver = "s"', "'domain' must be a non-empty string"),
        ('label = "a"\nserver = ""\ndomain = "d"', "'server' must be a non-empty string"),
        ('label = "a"\nserver = "s"\ndomain = "d"\nport = 0', "'port' must be in 1..65535"),
        ('label = "a"\nserver = "s"\ndomain = "d"\nport = 70000', "'port' must be in 1..65535"),
        ('label = "a"\nserver = "s"\ndomain = "d"\nport = "x"', "'port' must be an integer"),
        ('label = "a"\nserver = "s"\ndomain = "d"\nport = true', "'port' must be an integer"),
    ],
)
def test_config_malformed_links_are_parse_errors(tmp_path: Path, link: str, message: str) -> None:
    path = tmp_path / "c.toml"
    path.write_text(f"[[links]]\n{link}\n", encoding="utf-8")
    with pytest.raises(LegacyParseError, match=message):
        parse_legacy_config(path)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("links = 3\n", "must be an array of tables"),
        ("links = [1]\n", "entry #1 is not a table"),
        ("telemt = 3\n", "'telemt' must be a table"),
        ("[[links]\n", "invalid TOML"),
    ],
)
def test_config_wrong_shapes_are_parse_errors(tmp_path: Path, body: str, message: str) -> None:
    path = tmp_path / "c.toml"
    path.write_text(body, encoding="utf-8")
    with pytest.raises(LegacyParseError, match=message):
        parse_legacy_config(path)


def test_config_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(LegacyParseError, match="file not found"):
        parse_legacy_config(tmp_path / "absent.toml")


# --- assembly --------------------------------------------------------------------------------


def test_load_legacy_joins_meta_and_reports_the_leftovers() -> None:
    state = load_main()
    by = {u.username: u for u in state.users}
    assert by["alice"].meta is not None
    assert by["alice"].meta.email == "alice@example.com"
    assert by["frank"].meta is None  # in telemt.toml but not in users_meta.json
    assert state.meta_only == ("ghost",)  # in users_meta.json but not in telemt.toml
    assert [(f.role, f.state) for f in state.files] == [
        ("telemt.toml", "parsed"),
        ("users_meta.json", "parsed"),
        ("notification_log.jsonl", "parsed"),
        ("config.toml", "parsed"),
    ]
    assert state.config is not None


def test_load_legacy_with_only_the_telemt_file(tmp_path: Path) -> None:
    state = load_text(tmp_path, telemt_text({"alice": SECRET_A}))
    assert state.users[0].meta is None
    assert not state.meta.present
    assert state.config is None
    assert [f.state for f in state.files] == ["parsed", "not given", "not given", "not given"]


def test_load_legacy_given_but_missing_optional_files(tmp_path: Path) -> None:
    (tmp_path / "t.toml").write_text(telemt_text({"alice": SECRET_A}), encoding="utf-8")
    state = load_legacy(tmp_path / "t.toml", tmp_path / "m.json", tmp_path / "log.jsonl", None)
    assert [f.state for f in state.files] == ["parsed", "missing", "missing", "not given"]
    assert state.users[0].meta is None
    with pytest.raises(LegacyParseError, match="file not found"):
        load_legacy(tmp_path / "t.toml", None, None, tmp_path / "c.toml")


def test_safe_name_escapes_anything_that_is_not_a_plain_identifier() -> None:
    assert safe_name("alice.b-c_d") == "alice.b-c_d"
    assert safe_name("bad name") == "'bad name'"
    assert safe_name("\x1b[31mred") == "'\\x1b[31mred'"
    assert safe_name("иван") == "'\\u0438\\u0432\\u0430\\u043d'"
    long = safe_name("x y" * 100)
    assert long.endswith("...")
    assert len(long) < 90


# --- more failure paths -----------------------------------------------------------------------


def test_an_unreadable_file_is_a_parse_error_that_names_only_the_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "telemt.toml"
    path.write_text(f'[access.users]\nalice = "{SECRET_A}"\n', encoding="utf-8")

    real_stat = Path.stat

    def deny_stat(self: Path, *args: object, **kwargs: object) -> object:
        if self == path:
            raise PermissionError(13, "Permission denied")
        return real_stat(self, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", deny_stat)
        with pytest.raises(LegacyParseError, match="cannot read: Permission denied") as info:
            parse_telemt_toml(path)
    assert SECRET_A not in str(info.value)

    def fail_read(self: Path) -> bytes:
        raise OSError(5, "Input/output error")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_bytes", fail_read)
        with pytest.raises(LegacyParseError, match="cannot read: Input/output error"):
            parse_telemt_toml(path)


@pytest.mark.parametrize("error", [TOMLKitError("x"), RecursionError()])
def test_other_toml_library_failures_are_parse_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    path = tmp_path / "telemt.toml"
    path.write_text("[access]\n", encoding="utf-8")

    def explode(text: str) -> object:
        raise error

    monkeypatch.setattr(tomlkit, "parse", explode)
    with pytest.raises(LegacyParseError, match=rf"invalid TOML \({type(error).__name__}\)"):
        parse_telemt_toml(path)


def test_absurdly_nested_json_is_a_parse_error_not_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "users_meta.json"
    path.write_text("[" * 200_000, encoding="utf-8")
    with pytest.raises(LegacyParseError, match="nested too deeply"):
        parse_users_meta(path)
    log = tmp_path / "log.jsonl"
    log.write_text("[" * 200_000 + "\n" + '{"user": "alice", "type": "x", "status": "sent"}\n')
    result = parse_notification_log(log)
    assert (result.entries, result.malformed_lines) == (1, 1)


@pytest.mark.parametrize(
    ("table", "value", "expected"),
    [
        ("user_rate_limits", "5", True),
        ("user_rate_limits", "0", False),
        ("user_max_tcp_conns", "true", True),
        ("user_max_tcp_conns", "false", True),  # a boolean is no number: reported to be safe
        ("user_data_quota", "1.5", True),
        ("user_ad_tags", "5", False),
    ],
)
def test_odd_limit_values_are_reported_rather_than_ignored(
    tmp_path: Path, table: str, value: str, expected: bool
) -> None:
    body = telemt_text({"alice": SECRET_A}) + f"[access.{table}]\nalice = {value}\n"
    assert bool(load_text(tmp_path, body).users[0].limits) is expected


@pytest.mark.parametrize(
    ("value", "text"),
    [("5", "5"), ('"5"', "str value"), ("2.5", "float value"), ("true", "bool value")],
)
def test_odd_global_limit_values_are_blocking_too(tmp_path: Path, value: str, text: str) -> None:
    body = f"[access]\nuser_max_tcp_conns_global_each = {value}\n" + telemt_text({"a": SECRET_A})
    assert load_text(tmp_path, body).access.global_limits == (
        ("user_max_tcp_conns_global_each", text),
    )


# --- review round: nothing from a file may travel with an exception -----------------------------


def _assert_clean_error(info: pytest.ExceptionInfo[LegacyParseError], *needles: str) -> None:
    """The error carries no file content, in its text or through its exception chain."""
    error = info.value
    assert error.__cause__ is None
    assert error.__suppress_context__ is True  # a traceback does not show the library's frames
    for needle in needles:
        assert needle not in str(error)
        assert needle not in repr(error)


def test_an_unexpected_toml_library_failure_is_a_parse_error_without_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "telemt.toml"
    path.write_text(f'[access.users]\nalice = "{SECRET_A}"\n', encoding="utf-8")

    def explode(text: str) -> object:
        raise TypeError(f"bug while parsing {text}")  # a library bug that quotes its input

    monkeypatch.setattr(tomlkit, "parse", explode)
    with pytest.raises(LegacyParseError, match=r"invalid TOML \(TypeError\)") as info:
        parse_telemt_toml(path)
    _assert_clean_error(info, SECRET_A)
    with pytest.raises(LegacyParseError, match=r"invalid TOML \(TypeError\)"):
        parse_legacy_config(path)


def test_errors_about_the_content_of_a_file_do_not_chain_the_original_exception(
    tmp_path: Path,
) -> None:
    toml = tmp_path / "telemt.toml"
    toml.write_text(f'[access.users]\nalice = "{SECRET_A}\n', encoding="utf-8")  # unterminated
    with pytest.raises(LegacyParseError, match="invalid TOML at line") as info:
        parse_telemt_toml(toml)
    _assert_clean_error(info, SECRET_A)

    binary = tmp_path / "binary.toml"
    binary.write_bytes(f'[access.users]\nalice = "{SECRET_A}"\n'.encode() + b"\xff")
    with pytest.raises(LegacyParseError, match="not valid UTF-8") as info:
        parse_telemt_toml(binary)
    _assert_clean_error(info, SECRET_A)

    meta = tmp_path / "users_meta.json"
    meta.write_text(f'{{"users": {{"alice": {{"email": "{SECRET_A}" ', encoding="utf-8")
    with pytest.raises(LegacyParseError, match="invalid JSON at line") as info:
        parse_users_meta(meta)
    _assert_clean_error(info, SECRET_A)

    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000, encoding="utf-8")
    with pytest.raises(LegacyParseError, match="nested too deeply") as info:
        parse_users_meta(deep)
    _assert_clean_error(info)


@pytest.mark.parametrize(
    ("api_url", "shown"),
    [
        ("http://127.0.0.1:9091", "http://127.0.0.1:9091"),
        ("http://admin:hunter2@127.0.0.1:9091/v1/users?token=abc#frag", "http://127.0.0.1:9091"),
        ("https://user@api.example.com/secret-path-token", "https://api.example.com"),
        ("http://[::1]:9091/", "http://[::1]:9091"),
        ("unix:///run/telemt.sock", "(not a URL)"),
        ("//127.0.0.1:9091/", "(not a URL)"),  # no scheme: not something v1 could have used
        ("hunter2", "(not a URL)"),
        ("http://host:99999/", "(not a URL)"),
        ("", "(not a URL)"),
    ],
)
def test_credentials_in_the_api_url_of_the_config_never_reach_the_result(
    tmp_path: Path, api_url: str, shown: str
) -> None:
    path = tmp_path / "config.toml"
    path.write_text(f'[telemt]\napi_url = "{api_url}"\n', encoding="utf-8")
    config = parse_legacy_config(path)
    assert config.telemt_api_url == shown
    for needle in ("hunter2", "abc", "secret-path-token", "frag", "admin"):
        assert needle not in repr(config)
    assert "api_url" not in " ".join(config.reported_only)  # a known key: nothing else echoes it


def test_a_config_without_an_api_url_has_none(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('[telemt]\nconfig_path = "/etc/telemt.toml"\n', encoding="utf-8")
    assert parse_legacy_config(path).telemt_api_url is None
