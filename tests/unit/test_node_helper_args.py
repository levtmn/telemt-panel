"""Argument validation of the node helper: tables for every pattern of design 10.2."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.node_helper.support import SHA_A, InProc, load_helper

helper = load_helper()
MARKER = "ZZQXMARKER"


def refused(func: object, *args: object) -> bool:
    try:
        func(*args)  # type: ignore[operator]
    except helper.HelperError as exc:
        assert exc.code == 2
        return True
    return False


# --- version ------------------------------------------------------------------------------

GOOD_VERSIONS = ["3.5.11", "0.0.0", "10.20.30", "00.01.002", "999999.999999.999999", "1.2.3"]
BAD_VERSIONS = [
    "",
    "3.5",
    "3.5.11.1",
    "v3.5.11",
    "3.5.11\n",
    " 3.5.11",
    "3.5.11 ",
    "3.5.x",
    "3.5.-1",
    "3.5.+1",
    "3..11",
    ".3.5.11",
    "3.5.11-rc1",
    "٣.٥.١١",  # arabic-indic digits
    "3.5.１１",  # fullwidth digits
    "1" * 40 + ".1.1",
    "../1.2.3",
    "1.2.3/..",
    "3.5.11\x00",
]


@pytest.mark.parametrize("token", GOOD_VERSIONS)
def test_version_accepts(token: str) -> None:
    assert helper.parse_version(token) == token


@pytest.mark.parametrize("token", BAD_VERSIONS)
def test_version_refuses(token: str) -> None:
    assert refused(helper.parse_version, token)


# --- sha256 -------------------------------------------------------------------------------

BAD_SHAS = [
    "",
    "a" * 63,
    "a" * 65,
    "A" * 64,
    "g" * 64,
    "a" * 63 + "\n",
    " " + "a" * 63,
    "a" * 32 + "-" + "a" * 31,
    "ａ" * 64,
    "0x" + "a" * 62,
]


def test_sha_accepts_lowercase_hex() -> None:
    assert helper.parse_sha(SHA_A) == SHA_A
    assert helper.parse_sha("0123456789abcdef" * 4)


@pytest.mark.parametrize("token", BAD_SHAS)
def test_sha_refuses(token: str) -> None:
    assert refused(helper.parse_sha, token)


# --- ports --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("token", "value"), [("1", 1), ("443", 443), ("9091", 9091), ("65535", 65535)]
)
def test_port_accepts(token: str, value: int) -> None:
    assert helper.parse_port(token) == value


@pytest.mark.parametrize(
    "token",
    ["0", "65536", "99999", "100000", "-1", "+1", "01", "1e3", " 1", "1 ", "", "٤٤٣",
     "99999999999999999999", "1.0", "0x1f", "443\n"],
)  # fmt: skip
def test_port_refuses(token: str) -> None:
    assert refused(helper.parse_port, token)


# --- mirror IPs ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("token", "canonical"),
    [
        ("203.0.113.5", "203.0.113.5"),
        ("2001:db8::1", "2001:db8::1"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("::ffff:203.0.113.5", "203.0.113.5"),
        ("10.0.0.1", "10.0.0.1"),
        ("fe80::1", "fe80::1"),
    ],
)
def test_mirror_ip_accepts_and_canonicalises(token: str, canonical: str) -> None:
    assert helper.parse_mirror_ip(token) == canonical


@pytest.mark.parametrize(
    "token",
    [
        "", "1.2.3", "256.1.1.1", "01.2.3.4", "1.2.3.4/32", "fe80::1%eth0", "0.0.0.0", "::",
        "127.0.0.1", "127.9.9.9", "::1", "224.0.0.1", "ff02::1", "1.2.3.4.5", "example.com",
        "1.2.3.4\n", "0x7f.1", "1.2.3.4 ", "::ffff:127.0.0.1", "::ffff:0.0.0.0",
        "2001:db8::g", "1:2:3:4:5:6:7:8:9", "999.999.999.999",
    ],
)  # fmt: skip
def test_mirror_ip_refuses(token: str) -> None:
    assert refused(helper.parse_mirror_ip, token)


# --- journal ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("token", "n"), [("1", 1), ("7", 7), ("123", 123), ("499", 499), ("500", 500)]
)
def test_journal_accepts(token: str, n: int) -> None:
    assert helper._args_journal([token]) == {"lines": n}


@pytest.mark.parametrize(
    "token", ["0", "501", "600", "1000", "-1", "01", "+5", "5 ", "abc", "", "5.0", "٥", "1e2"]
)
def test_journal_refuses(token: str) -> None:
    assert refused(helper._args_journal, [token])


def test_journal_needs_exactly_one_argument() -> None:
    assert refused(helper._args_journal, [])
    assert refused(helper._args_journal, ["5", "6"])


# --- apply-firewall -----------------------------------------------------------------------


def test_firewall_minimal() -> None:
    got = helper._args_firewall(["--listen-port", "9091", "--mirror-port", "8443"])
    assert got == {"listen_port": 9091, "mirror_port": 8443, "mirror_ips": []}


def test_firewall_any_order_and_dedupes_ips_keeping_order() -> None:
    got = helper._args_firewall(
        ["--mirror-ip", "203.0.113.9", "--mirror-port", "8443", "--mirror-ip", "198.51.100.1",
         "--listen-port", "9091", "--mirror-ip", "203.0.113.9"]
    )  # fmt: skip
    assert got["mirror_ips"] == ["203.0.113.9", "198.51.100.1"]


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--listen-port", "9091"],
        ["--mirror-port", "8443"],
        ["--listen-port", "9091", "--mirror-port"],
        ["--listen-port", "9091", "--mirror-port", "8443", "--listen-port", "1"],
        ["--listen-port", "9091", "--mirror-port", "8443", "--mirror-port", "1"],
        ["--listen-port=9091", "--mirror-port", "8443"],
        ["--listen", "9091", "--mirror-port", "8443"],
        ["--listen-port", "9091", "--mirror-port", "8443", "--bogus", "x"],
        ["--listen-port", "9091", "--mirror-port", "8443", "stray"],
        ["--listen-port", "0", "--mirror-port", "8443"],
        ["--listen-port", "9091", "--mirror-port", "70000"],
        ["--listen-port", "9091", "--mirror-port", "8443", "--mirror-ip", "bogus"],
        ["--listen-port", "9091", "--mirror-port", "8443", "--mirror-ip"],
        ["--listen-port", "--mirror-port", "8443", "9091"],
    ],
)
def test_firewall_refuses(args: list[str]) -> None:
    assert refused(helper._args_firewall, args)


def test_firewall_mirror_ip_count_is_bounded() -> None:
    base = ["--listen-port", "9091", "--mirror-port", "8443"]
    ok = [x for i in range(helper.MAX_MIRROR_IPS) for x in ("--mirror-ip", f"203.0.113.{i}")]
    assert len(helper._args_firewall(base + ok)["mirror_ips"]) == helper.MAX_MIRROR_IPS
    too_many = ok + ["--mirror-ip", "198.51.100.1"]
    assert refused(helper._args_firewall, base + too_many)


# --- verb argument shapes -----------------------------------------------------------------


@pytest.mark.parametrize("verb", ["facts", "read-config", "install-unit", "start", "stop",
                                  "restart", "enable", "disable", "status", "rollback-config",
                                  "expire-sweep"])  # fmt: skip
def test_verbs_without_arguments_refuse_extras(verb: str, tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    for extra in (["x"], ["--help"], ["1"], [SHA_A]):
        result = proc.call(verb, *extra)
        assert result.code == 2
        assert proc.commands == []


@pytest.mark.parametrize(
    ("verb", "args"),
    [
        ("put-binary", []),
        ("put-binary", ["3.5.11"]),
        ("put-binary", ["3.5.11", SHA_A, "extra"]),
        ("put-binary", [SHA_A, "3.5.11"]),
        ("put-config", []),
        ("put-config", [SHA_A, SHA_A]),
        ("put-access", ["bad"]),
        ("activate", []),
        ("activate", ["3.5.11", "extra"]),
        ("activate", ["latest"]),
        ("journal", []),
        ("journal", ["501"]),
    ],
)
def test_verbs_with_arguments_refuse_wrong_shapes(
    verb: str, args: list[str], tmp_path: Path
) -> None:
    proc = InProc(tmp_path)
    assert proc.call(verb, *args).code == 2
    assert proc.commands == []


# --- ssh command splitting ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "tokens"),
    [
        ("facts", ["facts"]),
        ("put-config " + SHA_A, ["put-config", SHA_A]),
        ("  facts  ", ["facts"]),
        ("journal   100", ["journal", "100"]),
        ("put-config '" + SHA_A + "'", ["put-config", SHA_A]),
        ('activate "3.5.11"', ["activate", "3.5.11"]),
        ("apply-firewall --listen-port 9091 --mirror-port 8443 --mirror-ip 2001:db8::1",
         ["apply-firewall", "--listen-port", "9091", "--mirror-port", "8443", "--mirror-ip", "2001:db8::1"]),
    ],
)  # fmt: skip
def test_ssh_split_accepts(raw: str, tokens: list[str]) -> None:
    assert helper.split_ssh_command(raw) == tokens


@pytest.mark.parametrize(
    "raw",
    [
        "", "   ", "facts\nstatus", "facts\r", "facts\t", "facts\x00", "facts\x1b[2J", "facts\x7f",
        "facts é", "факты", "facts \U0001f600", "a" * (8192 + 1),
        "put-config 'unterminated", 'put-config "x', "put-config \\",
    ],
)  # fmt: skip
def test_ssh_split_refuses(raw: str) -> None:
    assert refused(helper.split_ssh_command, raw)


SHELL_METACHARACTER_COMMANDS = [
    "facts; id",
    "facts && id",
    "facts || id",
    "facts | cat",
    "facts > /tmp/x",
    "facts < /etc/passwd",
    "facts $(id)",
    "facts `id`",
    "facts ${IFS}id",
    "facts $HOME",
    "facts &",
    "facts #comment",
    "facts *",
    "facts ?",
    "facts ~",
    "facts ../..",
    "facts /etc/passwd",
    "facts -- --",
    "facts =x",
    "facts a,b",
    "facts a@b",
    "facts a!b",
    "facts a%b",
    "facts a\\ b",
    "journal 5;id",
    "journal $((1+1))",
    "put-config " + SHA_A + ";id",
    "put-binary 3.5.11;id " + SHA_A,
    "activate 3.5.11$(id)",
    "FACTS",
    "Facts",
    "facts​",
]


@pytest.mark.parametrize("raw", SHELL_METACHARACTER_COMMANDS)
def test_ssh_metacharacters_are_refused_and_nothing_runs(raw: str, tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    result = proc.call(ssh=raw)
    assert result.code == 2, raw
    assert proc.commands == []
    assert result.out == ""
    assert result.err.count("\n") == 1


def test_ssh_without_command_is_refused(tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    result = proc.call("--ssh")  # env has no SSH_ORIGINAL_COMMAND
    assert result.code == 2
    assert "no command" in result.err
    assert proc.commands == []


def test_ssh_takes_no_extra_arguments(tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    assert proc.call("--ssh", "facts", env={"SSH_ORIGINAL_COMMAND": "facts"}).code == 2
    assert proc.commands == []


def test_ssh_ignores_ssh_original_command_in_local_mode(tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    result = proc.call("bogus-verb", env={"SSH_ORIGINAL_COMMAND": "facts"})
    assert result.code == 2
    assert proc.commands == []


def test_ssh_empty_environment_value_is_refused(tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    assert proc.call("--ssh", env={"SSH_ORIGINAL_COMMAND": ""}).code == 2


def test_token_count_is_bounded() -> None:
    raw = "facts " + " ".join(["a"] * helper.MAX_TOKENS)
    with pytest.raises(helper.HelperError) as err:
        helper.check_tokens(helper.split_ssh_command(raw))
    assert err.value.code == 2


def test_token_length_is_bounded() -> None:
    helper.check_tokens(["a" * 64])
    with pytest.raises(helper.HelperError):
        helper.check_tokens(["a" * 65])


# --- messages never echo the raw input, exit codes are fixed -------------------------------


@pytest.mark.parametrize(
    "args",
    [
        [MARKER],
        ["facts", MARKER],
        ["put-binary", MARKER, SHA_A],
        ["put-binary", "3.5.11", MARKER],
        ["put-config", MARKER],
        ["activate", MARKER],
        ["journal", MARKER],
        ["apply-firewall", "--listen-port", MARKER],
        ["apply-firewall", "--listen-port", "1", "--mirror-port", "2", "--mirror-ip", MARKER],
        ["apply-firewall", MARKER],
        [f"--{MARKER}"],
    ],
)
def test_refusals_never_echo_input(args: list[str], tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    for result in (proc.call(*args), proc.call(ssh=" ".join(args))):
        assert result.code == 2
        assert MARKER not in result.err
        assert MARKER not in result.out
        assert result.err.startswith("mtpanel-node: ")
        assert result.err.count("\n") == 1
    assert proc.commands == []


def test_no_arguments_prints_usage_and_exits_2(tmp_path: Path) -> None:
    result = InProc(tmp_path).call()
    assert result.code == 2
    assert "usage" in result.err


def test_version_and_help_are_local_only(tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    assert proc.call("--version").out == f"mtpanel-node {proc.helper.HELPER_VERSION}\n"
    assert "usage" in proc.call("--help").out
    assert proc.call(ssh="--version").code == 2
    assert proc.call(ssh="--help").code == 2


def test_internal_verb_is_unreachable_without_the_marker(tmp_path: Path) -> None:
    proc = InProc(tmp_path)
    assert proc.call("__install-access", SHA_A).code == 2
    assert proc.call(ssh="__install-access " + SHA_A, env={"MTPANEL_NODE_INTERNAL": "1"}).code == 2
    assert proc.commands == []


def test_verbs_table_is_exactly_design_10_2() -> None:
    assert set(helper.VERBS) == {
        "facts", "put-binary", "put-config", "put-access", "read-config", "install-unit",
        "activate", "start", "stop", "restart", "enable", "disable", "status",
        "rollback-config", "apply-firewall", "journal", "expire-sweep",
    }  # fmt: skip
    assert not [v for v in helper.VERBS if "delete" in v or "purge" in v or "rm" in v]


def test_only_expire_sweep_runs_without_root() -> None:
    assert [v for v, s in helper.VERBS.items() if not s.root] == ["expire-sweep"]


def test_mutating_verbs_take_the_operation_lock() -> None:
    locked = {v for v, s in helper.VERBS.items() if s.lock}
    assert locked == {
        "put-binary", "put-config", "put-access", "install-unit", "activate", "start", "stop",
        "restart", "enable", "disable", "rollback-config", "apply-firewall",
    }  # fmt: skip
