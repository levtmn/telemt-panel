"""One fake for every external command the node helper starts (systemctl, setpriv, nft, ...).

Each fake binary is a two-line shell script that execs this file with the tool name. Behaviour:

* every call is appended to ``$MTPANEL_FAKE_DIR/calls.jsonl`` (tool, argv, euid, and for
  ``nft -c -f FILE`` the content of FILE at call time);
* ``$MTPANEL_FAKE_DIR/rules.json`` is a list of ``{"tool", "match", "rc", "stdout", "stderr",
  "sleep"}``: the first rule whose ``match`` is a prefix of argv wins;
* built-ins when no rule matches: ``systemctl is-active`` prints the content of ``state`` (default
  ``inactive``), ``systemctl show`` prints the requested properties from ``show.json``,
  ``systemctl --version``, ``journalctl`` prints ``journal.txt``, ``setpriv`` records its options
  and then execs the command (as the test user, which is enough: the helper's own path rule is
  tested through the recorded argv).
"""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import json
import os
import sys
import time


def _read(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return default


def main() -> int:
    tool = sys.argv[1]
    argv = sys.argv[2:]
    fake_dir = os.environ["MTPANEL_FAKE_DIR"]
    record: dict[str, object] = {"tool": tool, "argv": argv, "euid": os.geteuid()}
    if tool == "nft" and "-f" in argv:
        record["file"] = _read(argv[argv.index("-f") + 1])
    with open(os.path.join(fake_dir, "calls.jsonl"), "a", encoding="utf-8") as log:
        log.write(json.dumps(record) + "\n")
    rules = json.loads(_read(os.path.join(fake_dir, "rules.json"), "[]"))
    for rule in rules:
        match = rule.get("match", [])
        if rule["tool"] == tool and argv[: len(match)] == match:
            if rule.get("sleep"):
                time.sleep(rule["sleep"])
            sys.stdout.write(rule.get("stdout", ""))
            sys.stderr.write(rule.get("stderr", ""))
            return int(rule.get("rc", 0))
    if tool == "systemctl":
        if argv[:1] == ["is-active"]:
            state = _read(os.path.join(fake_dir, "state"), "inactive").strip()
            sys.stdout.write(state + "\n")
            return 0 if state == "active" else 3
        if argv[:1] == ["--version"]:
            sys.stdout.write("systemd 252 (252.22-1~deb12u1)\n+PAM +AUDIT\n")
            return 0
        if argv[:1] == ["show"]:
            props = json.loads(_read(os.path.join(fake_dir, "show.json"), "{}"))
            wanted = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
            for key in wanted:
                sys.stdout.write(f"{key}={props.get(key, '')}\n")
            return 0
        return 0
    if tool == "journalctl":
        lines = _read(os.path.join(fake_dir, "journal.txt")).splitlines()
        count = int(argv[argv.index("-n") + 1]) if "-n" in argv else len(lines)
        sys.stdout.write("\n".join(lines[-count:]) + ("\n" if lines else ""))
        return 0
    if tool == "setpriv":
        rest = list(argv)
        while rest and rest[0].startswith("--"):
            rest.pop(0)
        if not rest:
            return 0
        os.execvp(rest[0], rest)  # noqa: S606
    return 0


if __name__ == "__main__":
    sys.exit(main())
