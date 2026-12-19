"""The text and JSON reports: content, caps, escaping and the no-secret rule."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from mtpanel.crypto import secret_fingerprint
from mtpanel.importer import ImportPlan, LegacyState, render_json, render_text, report_dict
from mtpanel.importer.apply import ApplyResult
from mtpanel.importer.plan import DbState
from mtpanel.importer.report import LIST_LIMIT, _moment
from mtpanel.importer.runner import Mode, RunResult
from mtpanel.importer.verify import verify_links
from tests.unit.test_importer_support import (
    EDGE_CONFIG,
    SECRET_A,
    assert_no_secrets,
    db_state,
    db_user,
    entry,
    generated_users,
    legacy_entries,
    load_clean,
    load_main,
    load_text,
    plan_of,
    telemt_text,
)


def _result(
    legacy: LegacyState,
    db: DbState | None = None,
    *,
    mode: Mode = "dry-run",
    applied: ApplyResult | None = None,
    refused: str | None = None,
    **options: Any,
) -> RunResult:
    plan: ImportPlan = plan_of(legacy, db, **options)
    return RunResult(mode, plan, verify_links(plan, legacy.config), applied, refused)


@pytest.fixture(scope="module")
def main_result() -> RunResult:
    return _result(load_main())


@pytest.fixture(scope="module")
def main_text(main_result: RunResult) -> str:
    return render_text(main_result)


# --- text ----------------------------------------------------------------------------------


def test_the_report_starts_with_the_mode_and_the_sources(main_text: str) -> None:
    lines = main_text.splitlines()
    assert lines[0] == "mtpanel legacy import - DRY RUN: nothing was written to the database"
    assert "Sources" in lines
    for role in ("telemt.toml", "users_meta.json", "notification_log.jsonl", "config.toml"):
        assert any(line.strip().startswith(role) and "parsed" in line for line in lines)


def test_counts_per_action(main_text: str) -> None:
    assert "Users (17 in telemt.toml, planned)" in main_text
    for line in ("  create    9", "  update    0", "  unchanged 0", "  skip      8"):
        assert line in main_text.splitlines()


def test_non_standard_expiries_are_listed_with_the_moscow_time(main_text: str) -> None:
    assert "non-standard expiry (not 23:59 Moscow), imported unchanged and flagged: 1" in main_text
    assert "    carol: 2026-05-15 12:00:00 MSK (2026-05-15T09:00:00Z)" in main_text


def test_users_without_expiry_and_expired_users_are_listed(main_text: str) -> None:
    assert "without expiry (system plan 'import', tagged for review): 1\n    dave\n" in main_text
    assert "already expired (cut marked as applied): 1" in main_text
    assert "    erin: 2025-11-30 23:59:00 MSK (2025-11-30T20:59:00Z)" in main_text


def test_every_skipped_user_is_listed_with_its_reason(main_text: str) -> None:
    assert "Skipped users: 8" in main_text
    for fragment in (
        "heidi: username differs only by case from: Heidi",
        "Heidi: username differs only by case from: heidi",
        "grace: secret is not 32 hexadecimal characters (length 25)",
        "ken: secret is not 32 hexadecimal characters (length 31)",
        "'bad name': username does not match",
        "mallory: expiry: not an RFC 3339 timestamp",
        "niaj: expiry: a date without a time of day is ambiguous",
    ):
        assert fragment in main_text


def test_unknown_and_extra_files_are_reported(main_text: str) -> None:
    assert "in users_meta.json but not in telemt.toml (1; ignored): ghost" in main_text
    assert "in telemt.toml but not in users_meta.json (9; defaults used): frank," in main_text
    assert "user_expirations entries for users not in [access.users] (1): zed" in main_text
    assert "[access] keys not imported: user_max_unique_ips_mode" in main_text
    assert "users_meta.json user keys not imported: nickname" in main_text
    assert "config.toml: [ssh] keys: host, key_path, user (not imported)" in main_text
    assert "config.toml: [admin] (not imported)" in main_text
    assert "notification log: 6 entries for 3 user(s), 2 malformed line(s)" in main_text
    assert "notification log renewed/sent: 2" in main_text


def test_limits_are_reported_but_not_imported(main_text: str) -> None:
    assert "Limits found in telemt.toml" in main_text
    assert "user_data_quota: 1 user(s)" in main_text
    assert "2 user(s) have a per-user limit" in main_text


def test_link_verification_headline_and_pending_links(main_text: str) -> None:
    assert "Link verification (legacy formula vs the new panel, byte for byte)" in main_text
    assert "  0 of 9 identical (4 link(s) per user)" in main_text
    assert "  result: PENDING" in main_text
    assert "links without an entry point: #1, #2, #3, #4" in main_text
    assert "link #1 primary - direct: NOT REGISTERED" in main_text


def test_the_verdict_line(main_text: str) -> None:
    assert main_text.rstrip().endswith(
        "Result: ATTENTION NEEDED (exit code 1): 8 skipped user(s), 0 blocking problem(s), "
        "link check pending"
    )


def test_identical_links_give_n_of_n(tmp_path: Path) -> None:
    legacy = load_clean()
    result = _result(legacy, db_state(entry_points=legacy_entries(legacy)))
    text = render_text(result)
    assert "  6 of 6 identical (4 link(s) per user)" in text
    assert "  result: IDENTICAL" in text
    assert text.rstrip().endswith("Result: OK")
    assert result.exit_code == 0
    assert "mismatch:" not in text


def test_a_mismatch_names_the_user_and_the_link_but_never_the_secret() -> None:
    legacy = load_clean()
    entries = legacy_entries(legacy)
    # the same entry point (the domain compares case-insensitively) with other bytes in its link
    entries[1] = replace(entries[1], tls_domain=entries[1].tls_domain.upper())
    result = _result(legacy, db_state(entry_points=entries))
    text = render_text(result)
    assert "result: MISMATCH" in text
    assert "mismatch: user alice, link #2" in text
    assert "mismatch: user ivan, link #2" in text
    assert "0 of 6 identical" in text
    assert result.exit_code == 1
    assert_no_secrets(text)


def test_nothing_to_compare_without_a_config(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}))
    text = render_text(_result(legacy))
    assert "NOT CHECKED: no config.toml given" in text
    assert "Entry points" not in text


def test_a_sync_report_says_what_was_written(main_result: RunResult) -> None:
    applied = ApplyResult(created=9, skipped=8, node_created=True, entry_points_created=2)
    result = RunResult("sync", main_result.plan, main_result.verification, applied)
    text = render_text(result)
    assert text.startswith("mtpanel legacy import - SYNC: applied in one transaction")
    assert "Users (17 in telemt.toml, applied)" in text
    assert (
        "written: created 9, updated 0, deleted 0, node registered yes, entry points created 2"
        in text
    )


def test_a_refused_sync_says_so(main_result: RunResult) -> None:
    result = RunResult(
        "sync", main_result.plan, main_result.verification, None, "link verification is mandatory"
    )
    text = render_text(result)
    assert text.startswith(
        "mtpanel legacy import - SYNC REFUSED: nothing was written (link verification is mandatory)"
    )
    assert "written:" not in text


def test_blockers_have_their_own_section(tmp_path: Path) -> None:
    body = "[access]\nuser_max_tcp_conns_global_each = 3\n" + telemt_text({"alice": SECRET_A})
    text = render_text(_result(load_text(tmp_path, body, None, EDGE_CONFIG)))
    assert "Blocking problems (a sync will refuse to run)" in text
    assert "  [access] user_max_tcp_conns_global_each = 3" in text
    assert "1 blocking problem(s)" in text


def test_planned_node_and_entry_points_are_described(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, EDGE_CONFIG)
    text = render_text(
        _result(legacy, node_name="edge", node_ips=("8.8.8.8", "8.8.4.4"), node_awg_ip="10.66.0.10")
    )
    assert "node edge: will be registered (layout legacy, observe)" in text
    assert "link #1 edge - direct: create" in text
    assert "link #2 edge - alt: create" in text
    assert "1 of 1 identical (2 link(s) per user)" in text
    assert "result: IDENTICAL" in text


def test_missing_optional_files_are_marked(tmp_path: Path) -> None:
    from mtpanel.importer import load_legacy

    (tmp_path / "t.toml").write_text(telemt_text({"alice": SECRET_A}), encoding="utf-8")
    legacy = load_legacy(tmp_path / "t.toml", tmp_path / "gone.json", None, None)
    text = render_text(_result(legacy))
    assert "missing (treated as empty)" in text
    assert "not given" in text


def test_a_clean_run_has_none_in_the_extras_section(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}))
    text = render_text(_result(legacy))
    assert "Unknown and extra\n  none\n" in text


# --- caps ----------------------------------------------------------------------------------


def test_long_lists_are_capped_in_the_text_but_complete_in_json(tmp_path: Path) -> None:
    users = {f"user{n:03d}": f"{n:032x}" for n in range(120)}
    # every one of them has a non-standard expiry and a malformed twin is skipped
    expirations = dict.fromkeys(users, "2026-05-15T09:00:00Z")
    bad = {f"bad{n:03d}": "nothex" for n in range(90)}
    legacy = load_text(tmp_path, telemt_text({**users, **bad}, expirations))
    result = _result(legacy)
    text = render_text(result)
    assert f"imported unchanged and flagged: {len(users)}" in text
    assert f"    ... and {len(users) - LIST_LIMIT} more" in text
    assert f"  ... and {len(bad) - LIST_LIMIT} more" in text
    assert text.count("user0") <= LIST_LIMIT + 10
    report = report_dict(result)
    assert len([u for u in report["users"] if u["expiry_nonstandard"]]) == 120
    assert len([u for u in report["users"] if u["action"] == "skip"]) == 90


def test_a_thousand_users_give_a_short_report(tmp_path: Path) -> None:
    telemt, meta = generated_users(1000)
    result = _result(load_text(tmp_path, telemt, meta, EDGE_CONFIG))
    assert len(render_text(result).splitlines()) < 100


# --- escaping ------------------------------------------------------------------------------


def test_the_text_is_printable_ascii_whatever_the_names_hold(tmp_path: Path) -> None:
    body = (
        '[access.users]\n"a\\u001b[2Jb" = "00112233445566778899aabbccddeeff"\n'
        '"\\u0438\\u0432\\u0430\\u043d" = "11111111111111111111111111111111"\n'
        '"x\\u202ey" = "22222222222222222222222222222222"\n'
    )
    text = render_text(_result(load_text(tmp_path, body)))
    assert all(char == "\n" or " " <= char <= "~" for char in text)
    assert "\x1b" not in text
    assert "\\u0438\\u0432\\u0430\\u043d" in text


def test_the_review_tag_is_never_printed_in_russian(main_text: str) -> None:
    assert "проверить" not in main_text
    assert not any(ord(char) > 126 for char in main_text)


# --- json ----------------------------------------------------------------------------------


def test_the_json_report_round_trips(main_result: RunResult) -> None:
    raw = render_json(main_result)
    assert raw.endswith("\n")
    assert json.loads(raw) == json.loads(json.dumps(report_dict(main_result)))
    assert raw.isascii()


def test_the_json_report_content(main_result: RunResult) -> None:
    report = report_dict(main_result)
    assert report["mode"] == "dry-run"
    assert report["exit_code"] == 1
    assert report["refused"] is None
    assert report["applied"] is None
    assert report["counts"] == {"create": 9, "update": 0, "unchanged": 0, "skip": 8}
    users = {u["username"]: u for u in report["users"]}
    assert users["carol"]["expiry_nonstandard"] is True
    assert users["dave"]["no_expiry"] is True
    assert users["dave"]["review_tag"] is True
    assert users["erin"]["expired"] is True
    assert users["ivan"]["status"] == "disabled"
    assert users["heidi"]["action"] == "skip"
    assert users["heidi"]["reasons"] == ["username differs only by case from: Heidi"]
    assert users["alice"]["limits"] == ["user_max_tcp_conns", "user_ad_tags"]
    verification = report["link_verification"]
    assert verification["status"] == "pending"
    assert verification["summary"] == "0 of 9 identical"
    assert verification["unregistered"] == [0, 1, 2, 3]
    assert report["extras"]["meta_only"] == ["ghost"]
    assert report["extras"]["notification_log"]["entries"] == 6
    assert [e["action"] for e in report["entry_points"]] == ["unregistered"] * 4


def test_secrets_appear_only_as_fingerprints(main_result: RunResult) -> None:
    report = report_dict(main_result)
    users = {u["username"]: u for u in report["users"]}
    assert users["alice"]["secret_fp"] == secret_fingerprint(SECRET_A)
    assert users["grace"]["secret_fp"] is None  # an invalid secret is not even fingerprinted
    assert "secret" not in {key for user in report["users"] for key in user if key != "secret_fp"}


def test_the_applied_block_of_a_sync(main_result: RunResult) -> None:
    applied = ApplyResult(created=9, updated=1, deleted=2, node_created=True)
    result = RunResult("sync", main_result.plan, main_result.verification, applied)
    block = report_dict(result)["applied"]
    assert block == {
        "created": 9,
        "updated": 1,
        "deleted": 2,
        "node_created": True,
        "entry_points_created": 0,
        "sync_rows_created": 0,
        "changed": True,
    }


@pytest.mark.parametrize("scenario", ["main", "clean", "mismatch", "blocked", "sync"])
def test_no_report_contains_a_secret(scenario: str, tmp_path: Path) -> None:
    if scenario == "main":
        result = _result(load_main())
    elif scenario == "clean":
        legacy = load_clean()
        result = _result(legacy, db_state(entry_points=legacy_entries(legacy)))
    elif scenario == "mismatch":
        legacy = load_clean()
        entries = legacy_entries(legacy)
        entries[0] = replace(entries[0], port=9999)
        result = _result(legacy, db_state(entry_points=entries))
    elif scenario == "blocked":
        body = "[access]\nuser_max_unique_ips_global_each = 2\n" + telemt_text({"alice": SECRET_A})
        result = _result(load_text(tmp_path, body, None, EDGE_CONFIG))
    else:
        base = _result(load_main())
        result = RunResult("sync", base.plan, base.verification, ApplyResult(created=9))
    assert_no_secrets(render_text(result), render_json(result))
    assert "tg://" not in render_text(result) + render_json(result)


# --- sections that need a database with history ------------------------------------------------


def test_deletions_and_kept_panel_users_are_reported(tmp_path: Path) -> None:
    db = db_state(
        [
            db_user("gone1", id=2, imported=True),
            db_user("gone2", id=3, imported=True),
            db_user("native", id=4, imported=False),
            db_user("alice", id=1),
        ]
    )
    result = _result(load_text(tmp_path, telemt_text({"alice": SECRET_A})), db)
    text = render_text(result)
    assert "no longer in the legacy files, marked deleted: 2\n    gone1\n    gone2\n" in text
    assert "panel users not in the legacy files, kept (created in the panel): 1" in text
    missing = {m["username"]: m["action"] for m in report_dict(result)["missing"]}
    assert missing == {"gone1": "delete", "gone2": "delete", "native": "keep"}


def test_users_meta_top_level_keys_are_reported(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), '{"users": {}, "extra": 1}')
    assert "users_meta.json top-level keys not imported: extra" in render_text(_result(legacy))


def test_a_flood_of_mismatches_is_capped_in_the_text(tmp_path: Path) -> None:
    telemt, _ = generated_users(LIST_LIMIT + 20)
    legacy = load_text(tmp_path, telemt, None, EDGE_CONFIG)
    # one registered entry point whose TLS domain differs in case only: every user mismatches on
    # link #1 (another domain would be another entry point)
    entries = [
        entry(1, "8.8.8.8", 443, "A.EXAMPLE.COM"),
        entry(2, "8.8.4.4", 8443, "b.example.com"),
    ]
    result = _result(legacy, db_state(entry_points=entries))
    text = render_text(result)
    assert result.verification.status == "mismatch"
    assert text.count("  mismatch: user ") == LIST_LIMIT
    assert f"  ... and {len(result.verification.mismatches) - LIST_LIMIT} more mismatches" in text
    assert len(report_dict(result)["link_verification"]["mismatches"]) == LIST_LIMIT + 20


def test_moments_are_rendered_in_moscow_time_and_never_crash() -> None:
    assert _moment(None) == "none"
    assert _moment(1782853140) == "2026-06-30 23:59:00 MSK (2026-06-30T20:59:00Z)"
    assert _moment(10**15) == f"epoch {10**15}"


# --- review round: a run that has nothing to do says so ------------------------------------


def _clean_result(**changes: Any) -> RunResult:
    legacy = load_clean()
    return _result(legacy, db_state(entry_points=legacy_entries(legacy)), **changes)


def test_a_sync_that_wrote_nothing_says_so_in_the_header_the_users_and_the_verdict(
    main_result: RunResult,
) -> None:
    result = RunResult("sync", main_result.plan, main_result.verification, ApplyResult(unchanged=9))
    text = render_text(result)
    assert text.startswith(
        "mtpanel legacy import - SYNC: nothing to write, the database already matches the "
        "legacy files"
    )
    assert "SYNC: applied in one transaction" not in text
    assert "  nothing was written: the database already matches the legacy files" in text
    report = report_dict(result)
    assert report["applied"]["changed"] is False
    assert report["pending_changes"] == main_result.plan.pending_changes


def test_the_verdict_of_a_clean_noop_sync_is_ok_with_a_note() -> None:
    base = _clean_result()
    result = RunResult("sync", base.plan, base.verification, ApplyResult(unchanged=6))
    # six users to create in the plan: use the planned counts only for the verdict wording
    assert result.exit_code == 0
    assert render_text(result).rstrip().endswith("Result: OK (nothing was written)")


def test_a_sync_that_wrote_something_has_no_such_note(main_result: RunResult) -> None:
    for applied in (
        ApplyResult(created=1),
        ApplyResult(updated=1),
        ApplyResult(deleted=1),
        ApplyResult(node_created=True),
        ApplyResult(entry_points_created=1),
    ):
        text = render_text(RunResult("sync", main_result.plan, main_result.verification, applied))
        assert "already matches the legacy files" not in text
        assert "SYNC: applied in one transaction" in text
        assert report_dict(RunResult("sync", main_result.plan, main_result.verification, applied))[
            "applied"
        ]["changed"]


def test_a_dry_run_with_nothing_to_change_says_so(tmp_path: Path) -> None:
    result = _result(load_text(tmp_path, "[access.users]\n"))
    assert result.plan.pending_changes == 0
    assert "  nothing to change: the database already matches the legacy files" in render_text(
        result
    )
    assert report_dict(result)["pending_changes"] == 0


def test_a_dry_run_with_work_to_do_does_not_claim_otherwise(main_result: RunResult) -> None:
    assert main_result.plan.pending_changes > 0
    assert "already matches the legacy files" not in render_text(main_result)


def test_last_seen_and_sent_flag_counts_are_reported(main_result: RunResult) -> None:
    text = render_text(main_result)
    assert "have a legacy last_seen time (not imported; the panel records activity itself)" in text
    extras = report_dict(main_result)["extras"]
    assert extras["users_with_last_seen"] == main_result.plan.notes.users_with_last_seen >= 1
    assert extras["users_with_sent_flags"] == main_result.plan.notes.users_with_sent_flags >= 1


def test_file_paths_and_messages_are_escaped_too(tmp_path: Path) -> None:
    """A path with a terminal escape sequence in it must not reach the terminal as it is."""
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}))
    hostile = replace(
        legacy,
        files=(
            replace(legacy.files[0], path="/tmp/\x1b[2Jdir/t\u0438.toml"),
            *legacy.files[1:],
        ),
    )
    text = render_text(_result(hostile))
    assert all(char == "\n" or " " <= char <= "~" for char in text)
    assert "\x1b" not in text
    assert "\\x1b[2Jdir" in text  # shown escaped, not dropped
    assert "\\u0438" in text
