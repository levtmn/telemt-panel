"""Fuzzing the node helper's front door: nothing outside the allowed command set ever runs.

~10k random argv / SSH_ORIGINAL_COMMAND strings (shell metacharacters, unicode, NULs, huge
lengths, mutated valid commands) go through ``main()`` in-process with ``run_cmd`` recorded. The
invariants: no traceback, a fixed exit-code set, a one-line message, every executed command is
one of the exact shapes the verbs may start, and every file operation stays below the test root.
"""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.integration.node_helper.support import InProc

PAYLOAD = b"a = 1\n"
SHA = hashlib.sha256(PAYLOAD).hexdigest()
SETTINGS = {
    "derandomize": True,
    "deadline": None,
    "database": None,
    "suppress_health_check": [HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
}

TEMPLATES = [
    "facts",
    "status",
    "read-config",
    "install-unit",
    "rollback-config",
    "expire-sweep",
    "start",
    "stop",
    "restart",
    "enable",
    "disable",
    f"put-binary 3.5.11 {SHA}",
    f"put-config {SHA}",
    f"put-access {SHA}",
    "activate 3.5.11",
    "journal 50",
    "apply-firewall --listen-port 9091 --mirror-port 8443 --mirror-ip 203.0.113.5",
    "apply-firewall --listen-port 9091 --mirror-port 8443",
]
NASTY = [
    ";", "|", "&", "$", "`", "(", ")", "<", ">", "{", "}", "[", "]", "!", "*", "?", "~", "#", "\\",
    "'", '"', " ", "\t", "\n", "\r", "\x00", "\x1b", "\x7f", "é", "‮", "\U0001f600",
    "$(id)", "`id`", "&&", "||", ";id", "\n id", "../", "/etc/passwd", "%00", "--", "-", "=",
    ",", "٣", "１", "e", "ee", "0", "-1", "99999999999999999999", "NaN", "ß",
]  # fmt: skip

# The exact command shapes a verb may start (argv[1:] after the tool).
SYSTEMCTL_ACTIONS = {"start", "stop", "restart", "enable", "disable"}
SHOW_PROPS = {
    "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "User",
    "ExecStart", "MainPID", "NRestarts", "ExecMainStatus", "ActiveEnterTimestamp",
}  # fmt: skip
SHA_RE = re.compile(r"[0-9a-f]{64}")


def allowed_command(argv: list[str], sys_exe: str) -> bool:
    tool = os.path.basename(argv[0])
    rest = argv[1:]
    if tool == "systemctl":
        if rest in (
            ["--version"],
            ["is-active", "telemt.service"],
            ["daemon-reload"],
            ["enable", "mtpanel-nft.service"],
            ["enable", "--now", "mtpanel-expire.timer"],
            ["restart", "mtpanel-nft.service"],
        ):
            return True
        if len(rest) == 2 and rest[0] in SYSTEMCTL_ACTIONS and rest[1] == "telemt.service":
            return True
        if rest[:2] == ["show", "telemt.service"] and rest[2:3] == ["--no-pager"]:
            tail = rest[3:]
            return (
                len(tail) % 2 == 0
                and tail[0::2] == ["-p"] * (len(tail) // 2)
                and set(tail[1::2]) <= SHOW_PROPS
            )
        return False
    if tool == "journalctl":
        return (
            rest[:5] == ["-u", "telemt.service", "-n", rest[3], "--no-pager"]
            and rest[3].isdigit()
            and 1 <= int(rest[3]) <= 500
            and rest[5:] == ["--no-hostname", "-o", "short-iso"]
        )
    if tool == "nft":
        return len(rest) == 3 and rest[:2] == ["-c", "-f"] and rest[2].endswith("/nft.conf.new")
    if tool == "ufw":
        return rest == ["status"]
    if tool == "firewall-cmd":
        return rest in (["--state"], ["--list-all"])
    if tool == "setpriv":
        fixed = ["--reuid=telemt", "--regid=telemt", "--clear-groups", "--no-new-privs"]
        if rest[:4] != fixed or rest[4] != "--inh-caps=-all":
            return False
        command = rest[5:]
        if os.path.basename(command[0]) == "timeout":
            return (
                command[1] == "10"
                and "/opt/telemt/versions/" in command[2]
                and command[3:] == ["--version"]
            )
        return (
            command[0] == sys_exe
            and command[1] == "-I"
            and command[3] == "__install-access"
            and SHA_RE.fullmatch(command[4]) is not None
            and len(command) == 5
        )
    return False


def mutate(base: str, ops: list[tuple[int, int, str]]) -> str:
    text = base
    for kind, position, payload in ops:
        pos = position % (len(text) + 1)
        if kind % 5 == 0:
            text = text[:pos] + payload + text[pos:]
        elif kind % 5 == 1:
            text = text[:pos] + text[pos + 1 :]
        elif kind % 5 == 2:
            text = text + " " + payload
        elif kind % 5 == 3:
            text = text[:pos]
        else:
            tokens = text.split(" ")
            tokens.insert(pos % (len(tokens) + 1), payload)
            text = " ".join(tokens)
    return text


class Harness:
    def __init__(self, root: Path) -> None:
        self.proc = InProc(root)
        self.root = str(root)
        self.paths: list[str] = []
        self.calls = 0

    def check(self, result_code: int, err: str, out: str) -> None:
        assert result_code in (0, 1, 2, 3, 4), result_code
        assert "Traceback" not in err and "Traceback" not in out
        if result_code != 0:
            assert err.startswith("mtpanel-node: "), err
        assert err.count("\n") <= 2
        for argv in self.proc.commands:
            assert allowed_command(argv, self.proc.helper_exe), argv
        if result_code == 2:
            assert self.proc.commands == []

    def run(self, *args: str, ssh: str | None = None, stdin: bytes = b"") -> int:
        self.proc.commands.clear()
        result = self.proc.call(*args, ssh=ssh, stdin=stdin)
        self.calls += 1
        self.check(result.code, result.err, result.out)
        return result.code


@pytest.fixture
def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Harness:
    root = tmp_path / "node"
    h = Harness(root)
    h.proc.helper_exe = __import__("sys").executable  # type: ignore[attr-defined]
    real_open, real_replace, real_mkdir = os.open, os.replace, os.mkdir
    real_symlink, real_unlink, real_rename = os.symlink, os.unlink, os.rename

    def guard(path: object) -> None:
        text = os.fsdecode(path)  # type: ignore[arg-type]
        if not text.startswith("/proc/") and not text.startswith("/sys/"):
            h.paths.append(text)

    def wrap(real):  # type: ignore[no-untyped-def]
        def inner(path, *args, **kwargs):  # type: ignore[no-untyped-def]
            if isinstance(path, (str, bytes, os.PathLike)):
                guard(path)
            return real(path, *args, **kwargs)

        return inner

    monkeypatch.setattr(os, "open", wrap(real_open))
    monkeypatch.setattr(os, "mkdir", wrap(real_mkdir))
    monkeypatch.setattr(os, "unlink", wrap(real_unlink))
    monkeypatch.setattr(
        os, "rename", lambda a, b, *x, **k: (guard(a), guard(b), real_rename(a, b, *x, **k))[-1]
    )
    monkeypatch.setattr(
        os, "replace", lambda a, b, *x, **k: (guard(a), guard(b), real_replace(a, b, *x, **k))[-1]
    )
    monkeypatch.setattr(
        os, "symlink", lambda a, b, *x, **k: (guard(b), real_symlink(a, b, *x, **k))[-1]
    )
    return h


def assert_confined(h: Harness) -> None:
    outside = [
        p
        for p in h.paths
        if not os.path.realpath(p).startswith(os.path.realpath(h.root))
        and not p.startswith(("/dev/null", "/usr/", "/lib", "/etc/os-release"))
        and "pytest" not in p
        and "hypothesis" not in p
        and ".pyc" not in p
        and not p.startswith(
            ("/tmp/", "/home/", "/root/", "/proc", "/sys", "/etc/ld", "/etc/localtime")
        )
    ]
    assert outside == [], outside[:5]


@settings(max_examples=3000, **SETTINGS)
@given(raw=st.text(max_size=300))
def test_fuzz_arbitrary_unicode_ssh_commands(harness: Harness, raw: str) -> None:
    harness.run(ssh=raw)


@settings(max_examples=2500, **SETTINGS)
@given(
    raw=st.lists(st.sampled_from(NASTY + list("abcdefxyz0123456789 .-:")), max_size=40).map("".join)
)
def test_fuzz_shell_metacharacter_soup(harness: Harness, raw: str) -> None:
    code = harness.run(ssh=raw)
    assert code in (0, 1, 2, 3, 4)


@settings(max_examples=3500, **SETTINGS)
@given(
    base=st.sampled_from(TEMPLATES),
    ops=st.lists(
        st.tuples(st.integers(0, 50), st.integers(0, 200), st.sampled_from(NASTY)), max_size=4
    ),
    use_ssh=st.booleans(),
)
def test_fuzz_mutated_valid_commands(
    harness: Harness, base: str, ops: list[tuple[int, int, str]], use_ssh: bool
) -> None:
    command = mutate(base, ops)
    if use_ssh:
        harness.run(ssh=command, stdin=PAYLOAD)
    else:
        harness.run(*command.split(" "), stdin=PAYLOAD)


@settings(max_examples=1500, **SETTINGS)
@given(argv=st.lists(st.text(max_size=70), max_size=8))
def test_fuzz_arbitrary_argv_lists(harness: Harness, argv: list[str]) -> None:
    harness.run(*argv, stdin=PAYLOAD)


@settings(max_examples=60, **SETTINGS)
@given(
    size=st.integers(min_value=1000, max_value=300_000),
    filler=st.sampled_from(["a", " ", "a ", "é", ";", "'", "$"]),
)
def test_fuzz_huge_commands(harness: Harness, size: int, filler: str) -> None:
    raw = (filler * size)[:size]
    limit = harness.proc.helper.MAX_RAW_COMMAND
    # whitespace-only padding is legal below the limit ("facts" + blanks); everything else is not
    assert harness.run(ssh=raw) == 2
    assert harness.run(ssh="facts " + raw) in (
        (0, 1) if raw.isspace() and size + 6 <= limit else (2,)
    )
    assert harness.run("facts", raw) == 2


@settings(max_examples=400, **SETTINGS)
@given(
    data=st.binary(max_size=3000), verb=st.sampled_from(["put-config", "put-access", "put-binary"])
)
def test_fuzz_random_stdin_never_writes_without_a_matching_sha(
    harness: Harness, tmp_path: Path, data: bytes, verb: str
) -> None:
    wrong = hashlib.sha256(data + b"x").hexdigest()
    args = ["3.5.11", wrong] if verb == "put-binary" else [wrong]
    code = harness.run(verb, *args, stdin=data)
    assert code in (3, 4)
    root = Path(harness.root)
    assert not (root / "etc/telemt/telemt.toml").exists()
    assert not (root / "etc/telemt/access/access.toml").exists()
    assert not (root / "opt/telemt/versions/3.5.11/telemt").exists()


def test_fuzz_confines_file_operations_to_the_root(harness: Harness) -> None:
    for command in TEMPLATES:
        harness.run(ssh=command, stdin=PAYLOAD)
    assert harness.calls == len(TEMPLATES)
    assert harness.paths, "the file guard recorded nothing: the test is vacuous"
    assert_confined(harness)


def test_templates_reach_every_tool_through_the_predicate(harness: Harness) -> None:
    """Non-vacuity: the valid templates really start commands and the predicate accepts them."""
    seen: set[str] = set()
    for command in TEMPLATES:
        harness.run(ssh=command, stdin=PAYLOAD)
        seen.update(os.path.basename(argv[0]) for argv in harness.proc.commands)
    harness.proc.rc_for["systemctl"] = 0
    harness.run("facts")
    seen.update(os.path.basename(argv[0]) for argv in harness.proc.commands)
    assert {"systemctl", "setpriv", "nft", "journalctl"} <= seen


@pytest.mark.parametrize(
    "argv",
    [
        ["/usr/bin/systemctl", "restart", "sshd.service"],
        ["/usr/bin/systemctl", "restart", "telemt.service", "--force"],
        ["/usr/bin/systemctl", "poweroff"],
        ["/usr/bin/systemctl", "show", "ssh.service", "--no-pager"],
        ["/usr/bin/systemctl", "show", "telemt.service", "--no-pager", "-p", "Environment"],
        ["/usr/bin/nft", "-f", "/etc/mtpanel-node/nft.conf.new"],
        ["/usr/bin/nft", "flush", "ruleset"],
        ["/usr/bin/journalctl", "-u", "ssh.service", "-n", "5"],
        ["/usr/bin/journalctl", "-u", "telemt.service", "-n", "501", "--no-pager",
         "--no-hostname", "-o", "short-iso"],
        ["/usr/bin/setpriv", "--reuid=root", "--regid=telemt", "--clear-groups", "--no-new-privs",
         "--inh-caps=-all", "/bin/sh"],
        ["/usr/bin/setpriv", "--reuid=telemt", "--regid=telemt", "--clear-groups", "--no-new-privs",
         "--inh-caps=-all", "/bin/sh", "-c", "id"],
        ["/bin/sh", "-c", "id"],
        ["/usr/bin/curl", "http://example.org"],
        ["/usr/bin/ufw", "disable"],
        ["/usr/bin/firewall-cmd", "--reload"],
    ],
)  # fmt: skip
def test_the_predicate_rejects_anything_outside_the_allowed_set(argv: list[str]) -> None:
    assert not allowed_command(argv, "/usr/bin/python3")
