"""plan_import: one test per branch (pure, no database)."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.seed import IMPORT_PLAN_CODE
from mtpanel.importer import Action, DbState, ImportPlan, plan_import
from mtpanel.importer.plan import (
    MASS_DELETE_MIN,
    REVIEW_TAG,
    DbNode,
    DbPlan,
    DbUser,
    fixed_clock,
)
from mtpanel.timeutil import expiry_ts
from tests.unit.test_importer_support import (
    FIXTURE_SECRETS,
    NOW,
    SECRET_A,
    SECRET_B,
    db_state,
    db_user,
    entry,
    item_of,
    legacy_entries,
    load_clean,
    load_main,
    load_text,
    options,
    plan_of,
    settings,
    telemt_text,
)

SECRET_C = "11111111111111111111111111111111"


@pytest.fixture(scope="module")
def main_plan() -> ImportPlan:
    return plan_of(load_main())


def _one(tmp_path: Path, body: str, db: DbState | None = None, **changes: object) -> ImportPlan:
    return plan_of(load_text(tmp_path, body), db, **changes)


# --- the fixture as a whole ----------------------------------------------------------------


def test_main_fixture_counts(main_plan: ImportPlan) -> None:
    assert main_plan.counts() == {"create": 9, "update": 0, "unchanged": 0, "skip": 8}
    assert main_plan.now == NOW
    assert main_plan.blockers == ()
    assert [i.username for i in main_plan.skipped] == [
        "heidi",
        "Heidi",
        "grace",
        "ken",
        "bad name",
        "\u0438\u0432\u0430\u043d",
        "mallory",
        "niaj",
    ]


def test_main_fixture_creates_the_valid_users(main_plan: ImportPlan) -> None:
    created = [i.username for i in main_plan.users if i.action is Action.CREATE]
    assert created == ["alice", "bob", "carol", "dave", "erin", "frank", "ivan", "judy", "olivia"]


def test_no_secret_in_repr_of_plan_or_items(main_plan: ImportPlan) -> None:
    text = repr(main_plan)
    for secret in FIXTURE_SECRETS:
        assert secret not in text
        assert secret.lower() not in text.lower()
    assert "secret=" not in repr(item_of(main_plan, "alice").target)


def test_every_kept_and_valid_skipped_user_has_a_fingerprint_not_a_secret(
    main_plan: ImportPlan,
) -> None:
    alice = item_of(main_plan, "alice")
    assert alice.secret_fp == secret_fingerprint(SECRET_A)
    assert len(alice.secret_fp or "") == 16
    assert item_of(main_plan, "heidi").secret_fp is not None  # skipped, but the secret is valid
    assert item_of(main_plan, "grace").secret_fp is None  # an invalid secret gets no fingerprint
    assert item_of(main_plan, "ken").secret_fp is None


# --- create: field mapping -------------------------------------------------------------------


def test_normal_user_is_created_with_its_meta(main_plan: ImportPlan) -> None:
    alice = item_of(main_plan, "alice")
    assert alice.action is Action.CREATE
    target = alice.target
    assert target is not None
    assert target.secret == SECRET_A
    assert target.display_name == "alice"
    assert target.plan_code == IMPORT_PLAN_CODE
    assert target.expires_at == expiry_ts(date(2026, 6, 30))
    assert target.expiry_nonstandard is False
    assert target.expiry_applied_at is None  # not expired at the fake now
    assert target.status == "active"
    assert target.disabled_reason is None
    assert target.email == "alice@example.com"
    assert target.notify_email is True
    assert target.legacy_peak_ips == 3
    assert target.legacy_peak_at == 1772359200
    assert target.category is None
    assert alice.limits == ("user_max_tcp_conns", "user_ad_tags")


def test_toml_datetime_expiry_gives_the_same_row_as_a_string(main_plan: ImportPlan) -> None:
    target = item_of(main_plan, "bob").target
    assert target is not None
    assert target.expires_at == expiry_ts(date(2026, 7, 31))
    assert target.email is None  # "" in v1
    assert target.notify_email is False


def test_nonstandard_moment_is_imported_unchanged_and_flagged(main_plan: ImportPlan) -> None:
    carol = item_of(main_plan, "carol")
    assert carol.target is not None
    assert carol.target.expires_at == 1778835600  # 2026-05-15T09:00:00Z, untouched
    assert carol.target.expiry_nonstandard is True


def test_user_without_expiry_gets_the_import_plan_and_the_review_tag(
    main_plan: ImportPlan,
) -> None:
    dave = item_of(main_plan, "dave")
    assert dave.no_expiry
    assert dave.review_tag
    assert dave.target is not None
    assert dave.target.expires_at is None
    assert dave.target.plan_code == IMPORT_PLAN_CODE
    assert dave.target.category == REVIEW_TAG
    assert dave.target.expiry_applied_at is None
    assert dave.target.notify_email is True  # legacy notify flag is kept
    assert dave.target.legacy_peak_ips == 1


def test_invalid_email_is_dropped_with_a_warning(main_plan: ImportPlan) -> None:
    dave = item_of(main_plan, "dave")
    assert dave.target is not None
    assert dave.target.email is None
    assert "e-mail address is invalid and was not imported" in dave.warnings


def test_expired_user_is_marked_as_already_cut(main_plan: ImportPlan) -> None:
    erin = item_of(main_plan, "erin")
    assert erin.expired
    assert erin.target is not None
    assert erin.target.expires_at == expiry_ts(date(2025, 11, 30))
    assert erin.target.expiry_applied_at == erin.target.expires_at
    assert erin.target.status == "active"  # the cut is the reconciler's business


def test_expiry_exactly_now_counts_as_expired(tmp_path: Path) -> None:
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-01-01T00:00:00Z"})
    plan = _one(tmp_path, body)
    assert item_of(plan, "alice").expired
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-01-01T00:00:01Z"})
    assert not item_of(_one(tmp_path, body), "alice").expired


def test_disabled_user_is_created_disabled_by_admin(main_plan: ImportPlan) -> None:
    ivan = item_of(main_plan, "ivan")
    assert ivan.target is not None
    assert (ivan.target.status, ivan.target.disabled_reason) == ("disabled", "admin")


def test_user_without_meta_gets_the_v1_defaults(main_plan: ImportPlan) -> None:
    frank = item_of(main_plan, "frank")
    assert frank.target is not None
    assert frank.target.email is None
    assert frank.target.notify_email is False  # v1: notify defaults to False
    assert frank.target.legacy_peak_ips is None


def test_uppercase_secret_is_kept_and_reported(main_plan: ImportPlan) -> None:
    judy = item_of(main_plan, "judy")
    assert judy.target is not None
    assert judy.target.secret == "ABCDEF0123456789ABCDEF0123456789"
    assert any("upper-case" in w for w in judy.warnings)
    assert main_plan.notes.uppercase_secrets == 2  # judy and olivia


def test_shared_secret_is_a_warning_not_a_skip(main_plan: ImportPlan) -> None:
    # judy and olivia share a secret apart from the case
    for name in ("judy", "olivia"):
        item = item_of(main_plan, name)
        assert item.action is Action.CREATE
        assert "secret is shared with another legacy user" in item.warnings
    assert main_plan.notes.shared_secret_users == 2


def test_local_datetime_expiry_is_taken_as_utc_with_a_warning(main_plan: ImportPlan) -> None:
    olivia = item_of(main_plan, "olivia")
    assert "expiry has no UTC offset and was taken as UTC" in olivia.warnings
    assert olivia.target is not None
    assert olivia.target.expires_at == expiry_ts(date(2026, 9, 1))
    assert any("max_active_ips" in w for w in olivia.warnings)  # the meta problem is surfaced


def test_optional_profile_keys_of_the_meta_are_used(tmp_path: Path) -> None:
    meta = (
        '{"users": {"alice": {"display_name": "Alice A", "category": "friends", '
        '"notes": "met at a party"}, "bob": {"category": "work"}}}'
    )
    body = telemt_text({"alice": SECRET_A, "bob": SECRET_B}, {"alice": "2026-06-30T20:59:00Z"})
    plan = plan_of(load_text(tmp_path, body, meta))
    alice = item_of(plan, "alice").target
    assert alice is not None
    assert (alice.display_name, alice.category, alice.notes) == (
        "Alice A",
        "friends",
        "met at a party",
    )
    bob = item_of(plan, "bob")
    assert bob.target is not None
    assert (bob.target.category, bob.target.notes) == ("work", REVIEW_TAG)  # no expiry: tagged
    assert bob.review_tag


def test_overlong_and_control_characters_in_free_text_are_cleaned(tmp_path: Path) -> None:
    meta = (
        '{"users": {"alice": {"display_name": "' + "x" * 300 + '", "category": "c\\u202eat",'
        ' "notes": "' + "n" * 5000 + '"}}}'
    )
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    plan = plan_of(load_text(tmp_path, body, meta))
    target = item_of(plan, "alice").target
    assert target is not None
    assert len(target.display_name) == 200
    assert target.category == "cat"  # the bidi override is dropped
    assert target.notes is not None
    assert len(target.notes) == 4000
    warnings = item_of(plan, "alice").warnings
    assert "display_name was clipped" in warnings
    assert "notes were clipped" in warnings


@pytest.mark.parametrize("field", ["display_name", "category", "notes", "email"])
def test_lone_surrogates_in_free_text_never_reach_the_plan(tmp_path: Path, field: str) -> None:
    """JSON allows the escape ``\\ud800``, SQLite cannot store it: the sync would fail half way."""
    record = {"email": "alice@example.com"}
    record[field] = "a\ud800b@example.com" if field == "email" else "a\ud800b"
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    plan = plan_of(load_text(tmp_path, body, json.dumps({"users": {"alice": record}})))
    target = item_of(plan, "alice").target
    assert target is not None
    for text in (target.display_name, target.category, target.notes, target.email):
        if text is not None:
            text.encode("utf-8")  # raises UnicodeEncodeError for a surrogate
    assert getattr(target, field) == ("ab@example.com" if field == "email" else "ab")


def test_text_that_is_only_surrogates_and_controls_is_nothing(tmp_path: Path) -> None:
    meta = json.dumps({"users": {"alice": {"display_name": "\ud800\u0000", "notes": "\udfff"}}})
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    target = item_of(plan_of(load_text(tmp_path, body, meta)), "alice").target
    assert target is not None
    assert target.display_name == "alice"  # falls back to the username
    assert target.notes is None


def test_expiring_users_use_the_chosen_plan_but_users_without_expiry_never_do(
    tmp_path: Path,
) -> None:
    body = telemt_text({"alice": SECRET_A, "bob": SECRET_B}, {"alice": "2026-06-30T20:59:00Z"})
    db = DbState(plans={"paid-1": DbPlan(7, "paid-1", True)})
    plan = _one(tmp_path, body, db, plan_code="paid-1")
    assert plan.blockers == ()
    alice, bob = item_of(plan, "alice").target, item_of(plan, "bob").target
    assert alice is not None
    assert alice.plan_code == "paid-1"
    assert bob is not None
    assert bob.plan_code == IMPORT_PLAN_CODE


@pytest.mark.parametrize("plans", [{}, {"paid-1": DbPlan(7, "paid-1", False)}])
def test_unknown_or_inactive_plan_is_a_blocker(tmp_path: Path, plans: dict[str, DbPlan]) -> None:
    plan = _one(
        tmp_path, telemt_text({"alice": SECRET_A}), DbState(plans=plans), plan_code="paid-1"
    )
    assert plan.blockers == ("--plan paid-1: no such active plan",)


# --- skip: reasons -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("username", "fragment"),
    [
        ("heidi", "username differs only by case from: Heidi"),
        ("Heidi", "username differs only by case from: heidi"),
        ("grace", "secret is not 32 hexadecimal characters (length 25)"),
        ("ken", "secret is not 32 hexadecimal characters (length 31)"),
        ("bad name", "username does not match"),
        ("\u0438\u0432\u0430\u043d", "username does not match"),
        ("mallory", "expiry: not an RFC 3339 timestamp with an offset"),
        ("niaj", "expiry: a date without a time of day is ambiguous"),
    ],
)
def test_skip_reasons(main_plan: ImportPlan, username: str, fragment: str) -> None:
    item = item_of(main_plan, username)
    assert item.action is Action.SKIP
    assert any(fragment in reason for reason in item.reasons), item.reasons
    assert item.target is None


def test_a_user_with_several_problems_lists_all_of_them(tmp_path: Path) -> None:
    body = (
        '[access.users]\n"bad name" = "nope"\n[access.user_expirations]\n"bad name" = "x"\n'
        '[access.user_enabled]\n"bad name" = 3\n'
    )
    item = item_of(_one(tmp_path, body), "bad name")
    assert len(item.reasons) == 4
    assert item.action is Action.SKIP


def test_username_of_65_characters_is_skipped_and_64_is_fine(tmp_path: Path) -> None:
    body = telemt_text({"a" * 64: SECRET_A, "b" * 65: SECRET_B})
    plan = _one(tmp_path, body)
    assert item_of(plan, "a" * 64).action is Action.CREATE
    assert item_of(plan, "b" * 65).action is Action.SKIP


def test_reserved_system_name_is_skipped(tmp_path: Path) -> None:
    plan = _one(tmp_path, telemt_text({"_probe": SECRET_A, "_PROBE": SECRET_B}))
    for name in ("_probe", "_PROBE"):
        assert "username is reserved for the system" in item_of(plan, name).reasons[0]


def test_three_way_case_duplicates_are_all_skipped(tmp_path: Path) -> None:
    plan = _one(tmp_path, telemt_text({"Ann": SECRET_A, "ann": SECRET_B, "ANN": SECRET_C}))
    assert plan.counts()["skip"] == 3
    assert "ann" in item_of(plan, "Ann").reasons[0]
    assert "ANN" in item_of(plan, "Ann").reasons[0]


def test_case_conflict_with_an_existing_panel_user(tmp_path: Path) -> None:
    db = db_state([db_user("Alice", id=5, imported=False)])
    plan = _one(tmp_path, telemt_text({"alice": SECRET_A}), db)
    item = item_of(plan, "alice")
    assert item.action is Action.SKIP
    assert item.reasons == ("username differs only by case from existing panel user: Alice",)
    # the panel's own "Alice" is untouched and not scheduled for deletion either: it has no
    # twin in the legacy files by exact name, but it is not an imported user
    assert [m.action for m in plan.missing] == ["keep"]


def test_system_user_and_deleted_user_names_are_not_reusable(tmp_path: Path) -> None:
    db = db_state(
        [
            db_user("sys", id=1, is_system=True),
            db_user("gone", id=2, status="deleted"),
        ]
    )
    plan = _one(tmp_path, telemt_text({"sys": SECRET_A, "gone": SECRET_B}), db)
    assert item_of(plan, "sys").reasons == ("username belongs to a system user of the panel",)
    assert item_of(plan, "gone").reasons == (
        "username belonged to a deleted panel user and is never reused",
    )
    assert plan.missing == ()  # neither is "missing": they are in the legacy files


def test_an_invalid_user_that_exists_in_the_panel_is_not_deleted(tmp_path: Path) -> None:
    db = db_state([db_user("alice", id=1)])
    plan = _one(tmp_path, telemt_text({"alice": "broken"}), db)
    assert item_of(plan, "alice").action is Action.SKIP
    assert plan.missing == ()


# --- update / unchanged -------------------------------------------------------------------------


def _alice_db(**fields: object) -> DbState:
    base: dict[str, object] = {
        "expires_at": expiry_ts(date(2026, 6, 30)),
        "email": "alice@example.com",
        "notify_email": True,
        "legacy_peak_ips": 3,
        "legacy_peak_at": 1772359200,
    }
    base.update(fields)
    return db_state([db_user("alice", id=1, **base)])


def _alice_text(**fields: str) -> tuple[str, str]:
    meta = (
        '{"users": {"alice": {"email": "alice@example.com", "notify": true, '
        '"max_active_ips": 3, "max_active_ips_at": "2026-03-01T10:00:00Z"}}}'
    )
    return telemt_text(
        {"alice": fields.get("secret", SECRET_A)}, {"alice": "2026-06-30T20:59:00Z"}
    ), meta


def test_identical_user_is_unchanged(tmp_path: Path) -> None:
    body, meta = _alice_text()
    plan = plan_of(load_text(tmp_path, body, meta), _alice_db())
    item = item_of(plan, "alice")
    assert item.action is Action.UNCHANGED
    assert item.changes == ()
    assert plan.pending_changes == 0


@pytest.mark.parametrize(
    ("db_fields", "changes"),
    [
        ({"secret": SECRET_B}, ("secret",)),
        ({"expires_at": expiry_ts(date(2026, 5, 31))}, ("expires_at",)),
        ({"expires_at": None}, ("expires_at",)),
        ({"expiry_nonstandard": True}, ("expiry_nonstandard",)),
        ({"email": None}, ("email",)),
        ({"email": "old@example.com"}, ("email",)),
        ({"notify_email": False}, ("notify_email",)),
        ({"legacy_peak_ips": 1}, ("legacy_peak_ips",)),
        ({"legacy_peak_at": 5}, ("legacy_peak_at",)),
        ({"legacy_peak_ips": None, "legacy_peak_at": None}, ("legacy_peak_ips", "legacy_peak_at")),
        (
            {"secret": SECRET_B, "email": None},
            ("secret", "email"),
        ),
    ],
)
def test_update_lists_exactly_the_changed_legacy_owned_fields(
    tmp_path: Path, db_fields: dict[str, object], changes: tuple[str, ...]
) -> None:
    body, meta = _alice_text()
    plan = plan_of(load_text(tmp_path, body, meta), _alice_db(**db_fields))
    item = item_of(plan, "alice")
    assert item.action is Action.UPDATE
    assert item.changes == changes
    assert plan.pending_changes == 1


def test_a_secret_differing_only_by_case_is_a_change(tmp_path: Path) -> None:
    body, meta = _alice_text(secret=SECRET_A.upper())
    plan = plan_of(load_text(tmp_path, body, meta), _alice_db())
    assert item_of(plan, "alice").changes == ("secret",)


def test_admin_owned_fields_never_cause_an_update(tmp_path: Path) -> None:
    body, meta = _alice_text()
    db = _alice_db(category="vip", notes="hand written")
    plan = plan_of(load_text(tmp_path, body, meta), db)
    assert item_of(plan, "alice").action is Action.UNCHANGED


def test_meta_fields_are_untouched_when_the_user_has_no_meta_record(tmp_path: Path) -> None:
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    meta = '{"users": {"somebody": {}}}'
    plan = plan_of(load_text(tmp_path, body, meta), _alice_db(email="kept@example.com"))
    assert item_of(plan, "alice").action is Action.UNCHANGED


def test_meta_fields_are_untouched_when_users_meta_was_not_given(tmp_path: Path) -> None:
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    plan = plan_of(
        load_text(tmp_path, body), _alice_db(email="kept@example.com", notify_email=False)
    )
    assert item_of(plan, "alice").action is Action.UNCHANGED


def test_clearing_the_email_in_legacy_clears_it_but_an_invalid_one_keeps_it(
    tmp_path: Path,
) -> None:
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    cleared = plan_of(
        load_text(tmp_path, body, '{"users": {"alice": {"email": "", "notify": true}}}'),
        _alice_db(legacy_peak_ips=None, legacy_peak_at=None),
    )
    assert item_of(cleared, "alice").changes == ("email",)
    invalid = plan_of(
        load_text(tmp_path, body, '{"users": {"alice": {"email": "nonsense", "notify": true}}}'),
        _alice_db(legacy_peak_ips=None, legacy_peak_at=None),
    )
    assert item_of(invalid, "alice").action is Action.UNCHANGED
    assert "e-mail address is invalid and was not imported" in item_of(invalid, "alice").warnings


def test_a_legacy_peak_never_lowers_the_panel_value_when_legacy_has_none(tmp_path: Path) -> None:
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    meta = '{"users": {"alice": {"email": "alice@example.com", "notify": true}}}'
    plan = plan_of(load_text(tmp_path, body, meta), _alice_db())
    assert item_of(plan, "alice").action is Action.UNCHANGED  # peak 3 stays


def test_expiry_cut_is_marked_when_the_legacy_expiry_moves_into_the_past(
    tmp_path: Path,
) -> None:
    body = telemt_text({"alice": SECRET_A}, {"alice": "2025-12-31T20:59:00Z"})
    meta = (
        '{"users": {"alice": {"email": "alice@example.com", "notify": true, '
        '"max_active_ips": 3, "max_active_ips_at": "2026-03-01T10:00:00Z"}}}'
    )
    plan = plan_of(load_text(tmp_path, body, meta), _alice_db())
    item = item_of(plan, "alice")
    assert item.changes == ("expires_at", "expiry_applied_at")
    assert item.target is not None
    assert item.target.expiry_applied_at == item.target.expires_at


# --- status rules -----------------------------------------------------------------------------


def _status_plan(
    tmp_path: Path, *, legacy_enabled: bool, db_status: str, db_reason: str | None
) -> tuple[ImportPlan, str]:
    flag = "" if legacy_enabled else "[access.user_enabled]\nalice = false\n"
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"}) + flag
    db = _alice_db(status=db_status, disabled_reason=db_reason)
    return plan_of(load_text(tmp_path, body), db), "alice"


@pytest.mark.parametrize(
    ("legacy_enabled", "db_status", "db_reason", "changes", "result"),
    [
        (False, "active", None, ("status",), ("disabled", "admin")),
        (True, "disabled", "admin", ("status",), ("active", None)),
        (False, "disabled", "admin", (), ("disabled", "admin")),
        (False, "disabled", "payment_rejected", (), ("disabled", "payment_rejected")),
        (False, "disabled", "abuse", (), ("disabled", "abuse")),
        (True, "active", None, (), ("active", None)),
        # a panel-side decision is never overridden by the legacy side
        (True, "disabled", "payment_rejected", (), ("disabled", "payment_rejected")),
        (True, "disabled", "abuse", (), ("disabled", "abuse")),
    ],
)
def test_status_rules(
    tmp_path: Path,
    legacy_enabled: bool,
    db_status: str,
    db_reason: str | None,
    changes: tuple[str, ...],
    result: tuple[str, str | None],
) -> None:
    plan, name = _status_plan(
        tmp_path, legacy_enabled=legacy_enabled, db_status=db_status, db_reason=db_reason
    )
    item = item_of(plan, name)
    assert item.changes == changes
    assert item.target is not None
    assert (item.target.status, item.target.disabled_reason) == result


def test_a_panel_decision_to_keep_a_user_disabled_is_reported(tmp_path: Path) -> None:
    plan, _ = _status_plan(tmp_path, legacy_enabled=True, db_status="disabled", db_reason="abuse")
    assert "kept disabled in the panel (reason: abuse)" in item_of(plan, "alice").warnings


# --- review tag on update --------------------------------------------------------------------


def test_removing_the_expiry_in_legacy_tags_the_user_once(tmp_path: Path) -> None:
    body = telemt_text({"alice": SECRET_A})
    db = db_state([db_user("alice", id=1, expires_at=expiry_ts(date(2026, 6, 30)))])
    plan = plan_of(load_text(tmp_path, body), db)
    item = item_of(plan, "alice")
    assert item.changes == ("expires_at", "review_tag")
    assert item.target is not None
    assert item.target.category == REVIEW_TAG
    # the next run: the user already has no expiry in the panel, so nothing is re-tagged
    tagged = db_state([db_user("alice", id=1, expires_at=None, category=REVIEW_TAG)])
    assert item_of(plan_of(load_text(tmp_path, body), tagged), "alice").action is Action.UNCHANGED
    reviewed = db_state([db_user("alice", id=1, expires_at=None, category=None)])
    assert item_of(plan_of(load_text(tmp_path, body), reviewed), "alice").action is Action.UNCHANGED


def test_the_review_tag_goes_to_the_notes_when_a_category_exists(tmp_path: Path) -> None:
    body = telemt_text({"alice": SECRET_A})
    db = db_state([db_user("alice", id=1, expires_at=5, category="vip", notes="old note")])
    item = item_of(plan_of(load_text(tmp_path, body), db), "alice")
    assert item.target is not None
    assert (item.target.category, item.target.notes) == ("vip", f"{REVIEW_TAG}. old note")


# --- panel users that left the legacy files ---------------------------------------------------


def _missing_plan(tmp_path: Path, db: DbState, legacy_users: dict[str, str]) -> ImportPlan:
    return plan_of(load_text(tmp_path, telemt_text(legacy_users)), db)


def test_an_imported_user_that_left_the_legacy_files_is_deleted(tmp_path: Path) -> None:
    db = db_state([db_user("gone", id=2, imported=True), db_user("alice", id=1)])
    plan = _missing_plan(tmp_path, db, {"alice": SECRET_A})
    assert [(m.username, m.action) for m in plan.missing] == [("gone", "delete")]
    assert item_of(plan, "alice").action is Action.UNCHANGED
    assert plan.pending_changes == 1  # the deletion


def test_a_user_created_in_the_panel_is_never_touched(tmp_path: Path) -> None:
    db = db_state([db_user("native", id=3, imported=False)])
    plan = _missing_plan(tmp_path, db, {"alice": SECRET_A})
    assert [(m.username, m.action, m.reason) for m in plan.missing] == [
        ("native", "keep", "created in the panel")
    ]
    assert plan.notes.kept_panel_only == 1
    assert plan.deletions == ()


def test_nothing_is_deleted_while_a_node_is_managed(tmp_path: Path) -> None:
    db = DbState(
        users={"gone": db_user("gone", id=2, imported=True)},
        nodes={"n1": DbNode(1, "n1", "active", "managed")},
    )
    plan = _missing_plan(tmp_path, db, {"alice": SECRET_A})
    assert [(m.action, m.reason) for m in plan.missing] == [("keep", "a node is in managed mode")]
    assert db.managed_nodes == 1


def _with_node(db: DbState, mode: str) -> DbState:
    return replace(db, nodes={"n1": DbNode(1, "n1", "active", mode)})


def test_updating_existing_users_is_a_blocker_once_a_node_is_managed(tmp_path: Path) -> None:
    body, meta = _alice_text()
    legacy = load_text(tmp_path, body, meta)
    db = _with_node(_alice_db(secret=SECRET_B), "managed")
    plan = plan_of(legacy, db)
    assert item_of(plan, "alice").action is Action.UPDATE
    assert len(plan.blockers) == 1
    assert "1 existing user(s) would be overwritten" in plan.blockers[0]
    assert "managed mode" in plan.blockers[0]
    forced = plan_of(legacy, db, allow_managed_overwrite=True)
    assert forced.blockers == ()
    assert item_of(forced, "alice").action is Action.UPDATE


def test_a_managed_node_does_not_block_creates_or_unchanged_users(tmp_path: Path) -> None:
    body, meta = _alice_text()
    legacy = load_text(tmp_path, body, meta)
    assert plan_of(legacy, _with_node(DbState(), "managed")).blockers == ()  # a create
    assert plan_of(legacy, _with_node(_alice_db(), "managed")).blockers == ()  # unchanged


def test_updates_are_fine_while_no_node_is_managed(tmp_path: Path) -> None:
    body, meta = _alice_text()
    db = _with_node(_alice_db(secret=SECRET_B), "observe")
    assert plan_of(load_text(tmp_path, body, meta), db).blockers == ()


def test_a_removed_managed_node_does_not_count(tmp_path: Path) -> None:
    db = DbState(
        users={"gone": db_user("gone", id=2, imported=True)},
        nodes={
            "n1": DbNode(1, "n1", "removed", "managed"),
            "n2": DbNode(2, "n2", "new", "observe"),
        },
    )
    assert db.managed_nodes == 0
    assert _missing_plan(tmp_path, db, {"alice": SECRET_A}).deletions[0].username == "gone"


def test_deleted_and_system_users_are_ignored_when_looking_for_missing(tmp_path: Path) -> None:
    db = db_state(
        [
            db_user("a", id=1, status="deleted"),
            db_user("_probe", id=2, is_system=True),
        ]
    )
    assert _missing_plan(tmp_path, db, {"alice": SECRET_A}).missing == ()


def _imported(count: int) -> list[DbUser]:
    return [db_user(f"imp{n}", id=n + 10, imported=True) for n in range(count)]


def test_mass_deletion_is_a_blocker_unless_allowed(tmp_path: Path) -> None:
    users = _imported(MASS_DELETE_MIN)  # all of them vanish: more than a quarter
    db = db_state(users)
    plan = _missing_plan(tmp_path, db, {"alice": SECRET_A})
    assert len(plan.deletions) == MASS_DELETE_MIN
    assert len(plan.blockers) == 1
    assert "refusing a mass deletion" in plan.blockers[0]
    allowed = plan_of(
        load_text(tmp_path, telemt_text({"alice": SECRET_A})), db, allow_mass_delete=True
    )
    assert allowed.blockers == ()


def test_deleting_a_small_share_is_not_a_mass_deletion(tmp_path: Path) -> None:
    keep = [db_user(f"k{n}", id=n + 100, imported=True) for n in range(40)]
    gone = _imported(MASS_DELETE_MIN)
    legacy_users = {u.username: f"{n:032x}" for n, u in enumerate(keep)}
    plan = _missing_plan(tmp_path, db_state([*keep, *gone]), legacy_users)
    assert len(plan.deletions) == MASS_DELETE_MIN
    assert plan.blockers == ()  # 10 of 50 is 20 percent


def test_an_empty_source_with_something_to_delete_is_a_blocker(tmp_path: Path) -> None:
    db = db_state([db_user("gone", id=2, imported=True)])
    plan = plan_of(load_text(tmp_path, "[access.users]\n"), db)
    assert len(plan.blockers) == 1
    assert "1 imported users are missing" in plan.blockers[0]


# --- blockers ---------------------------------------------------------------------------------


def test_a_global_limit_is_a_blocker(tmp_path: Path) -> None:
    body = (
        "[access]\nuser_max_tcp_conns_global_each = 3\nuser_max_unique_ips_global_each = 2\n"
        + telemt_text({"alice": SECRET_A})
    )
    plan = _one(tmp_path, body)
    assert len(plan.blockers) == 2
    assert plan.blockers[0].startswith("[access] user_max_tcp_conns_global_each = 3")
    assert "remove it from telemt.toml by hand" in plan.blockers[0]


def test_node_options_must_come_together() -> None:
    legacy = load_main()
    only_name = plan_of(legacy, node_name="primary")
    assert "--node-name and --node-ips must be given together" in only_name.blockers
    only_ips = plan_of(legacy, node_ips=("203.0.113.10",))
    assert "--node-name and --node-ips must be given together" in only_ips.blockers


# --- entry points and nodes -------------------------------------------------------------------


def test_without_node_options_all_links_are_reported_unregistered(main_plan: ImportPlan) -> None:
    assert main_plan.node is None
    assert [e.action for e in main_plan.entry_points] == ["unregistered"] * 4
    assert main_plan.entry_points[0].reason is not None
    assert "no --node-name/--node-ips" in main_plan.entry_points[0].reason


def test_links_of_the_given_node_become_direct_entry_points() -> None:
    db = db_state(nodes=[], entry_points=[])
    legacy = load_main()
    plan = plan_import(
        legacy,
        DbState(nodes={"primary": DbNode(1, "primary", "new", "observe")}),
        settings(),
        options(node_name="primary", node_ips=("203.0.113.10", "203.0.113.20")),
    )
    del db
    actions = [(e.index, e.action) for e in plan.entry_points]
    assert actions == [(0, "create"), (1, "create"), (2, "unregistered"), (3, "unregistered")]
    first = plan.entry_points[0]
    assert (first.host, first.port, first.tls_domain) == ("203.0.113.10", 443, "a.example.com")
    assert (first.sort_order, first.node_name) == (10, "primary")
    assert plan.entry_points[1].sort_order == 20
    assert plan.node is not None
    assert (plan.node.action, plan.node.node_id) == ("reuse", 1)
    assert "server is not one of --node-ips" in (plan.entry_points[2].reason or "")
    assert plan.pending_changes == 9 + 2


def test_a_new_node_needs_the_awg_address_and_a_public_ipv4() -> None:
    legacy = load_main()
    base: dict[str, Any] = {"node_name": "primary", "node_ips": ("203.0.113.10",)}
    missing_awg = plan_of(legacy, **base)
    assert any("--node-awg-ip" in b for b in missing_awg.blockers)
    private = plan_of(legacy, **base, node_awg_ip="10.66.0.10")
    # 203.0.113.0/24 is documentation space, not a global address
    assert any("public (global) IPv4" in b for b in private.blockers)
    assert not any("--node-awg-ip" in b for b in private.blockers)


def test_a_new_node_is_planned_from_the_given_facts(tmp_path: Path) -> None:
    config = (
        '[[links]]\nlabel = "main"\nserver = "8.8.8.8"\ndomain = "WWW.Example.com"\nport = 8444\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge-1", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10")
    assert plan.blockers == ()
    assert plan.node is not None
    assert (plan.node.action, plan.node.name) == ("create", "edge-1")
    assert plan.node.public_ipv4 == "8.8.8.8"
    assert plan.node.awg_ip == "10.66.0.10"
    assert plan.node.tls_domain == "www.example.com"  # normalised exactly like the domain does
    assert plan.node.listen_port == 8444
    assert plan.entry_points[0].tls_domain == "www.example.com"


@pytest.mark.parametrize(
    ("awg", "fragment"),
    [("10.67.0.5", "outside the AWG subnet"), ("not-an-ip", "not a valid IPv4 address")],
)
def test_awg_address_is_checked_against_the_subnet(tmp_path: Path, awg: str, fragment: str) -> None:
    config = '[[links]]\nlabel = "m"\nserver = "8.8.8.8"\ndomain = "www.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip=awg)
    assert any(fragment in b for b in plan.blockers)


@pytest.mark.parametrize(
    ("awg", "extra_subnets", "blocked"),
    [
        ("10.99.3.1", ["10.99.3.0/24"], False),  # a node on its own tunnel
        ("10.99.3.1", [], True),  # the subnet is not allowed
        ("10.99.3.0", ["10.99.3.0/24"], True),  # network address
        ("10.99.3.255", ["10.99.3.0/24"], True),  # broadcast address
        ("127.0.0.1", [], False),  # the loopback node
        ("127.0.0.2", [], True),
        ("10.66.0.1", [], True),  # hub
    ],
)
def test_node_awg_ip_uses_the_allowed_subnets_and_the_loopback_node(
    tmp_path: Path, awg: str, extra_subnets: list[str], blocked: bool
) -> None:
    from mtpanel.config import Net, Settings

    config = '[[links]]\nlabel = "m"\nserver = "8.8.8.8"\ndomain = "www.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    custom = Settings(env="dev", net=Net(awg_subnets=extra_subnets))
    plan = plan_import(
        legacy,
        DbState(),
        custom,
        options(node_name="edge", node_ips=("8.8.8.8",), node_awg_ip=awg),
    )
    assert any("--node-awg-ip" in b for b in plan.blockers) is blocked


def test_node_name_must_be_a_slug_and_not_a_removed_node(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "m"\nserver = "8.8.8.8"\ndomain = "www.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    bad = plan_of(legacy, node_name="Bad Name", node_ips=("8.8.8.8",))
    assert any("lowercase slug" in b for b in bad.blockers)
    removed = plan_import(
        legacy,
        DbState(nodes={"old": DbNode(3, "old", "removed", "observe")}),
        settings(),
        options(node_name="old", node_ips=("8.8.8.8",)),
    )
    assert any("is removed" in b for b in removed.blockers)
    assert removed.entry_points[0].action == "unregistered"


def test_unusable_node_ips_are_blockers(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "m"\nserver = "8.8.8.8"\ndomain = "www.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8", "127.0.0.1", "not an ip!"))
    assert sum("is not a usable IP address or hostname" in b for b in plan.blockers) == 2


def test_node_without_matching_links_registers_nothing(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "m"\nserver = "8.8.8.8"\ndomain = "www.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge", node_ips=("1.1.1.1",), node_awg_ip="10.66.0.10")
    assert plan.node is None
    assert plan.blockers == ()
    assert any("no [[links]] server matches --node-ips" in w for w in plan.warnings)


def test_node_options_without_a_config_warn(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}))
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",))
    assert any("--node-name needs --config" in w for w in plan.warnings)


def test_existing_entry_points_are_recognised_by_address_and_never_modified() -> None:
    legacy = load_clean()
    entries = legacy_entries(legacy)
    plan = plan_of(legacy, db_state(entry_points=entries))
    assert [e.action for e in plan.entry_points] == ["exists"] * 4
    assert [e.db_id for e in plan.entry_points] == [1, 2, 3, 4]
    assert plan.pending_changes == 6  # only the six users


def test_matching_ignores_case_and_brackets_of_the_legacy_server(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "m"\nserver = "Proxy.Example.com"\ndomain = "d.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(
        legacy, db_state(entry_points=[entry(1, "proxy.example.com", 443, "d.example.com")])
    )
    assert plan.entry_points[0].action == "exists"


@pytest.mark.parametrize(
    ("fields", "fragment"),
    [
        ({"in_links": False}, "hidden from links"),
        ({"node_status": "removed"}, "belongs to a removed node"),
    ],
)
def test_existing_but_unusable_entry_points_count_as_unregistered(
    fields: dict[str, object], fragment: str
) -> None:
    legacy = load_clean()
    assert legacy.config is not None
    first = legacy.config.links[0]
    plan = plan_of(
        legacy, db_state(entry_points=[entry(9, first.server, first.port, first.domain, **fields)])
    )
    item = plan.entry_points[0]
    assert item.action == "unregistered"
    assert fragment in (item.reason or "")
    assert item.db_id == 9


def test_two_links_with_the_same_server_and_two_domains_are_both_registered(
    tmp_path: Path,
) -> None:
    config = (
        '[[links]]\nlabel = "a"\nserver = "8.8.8.8"\ndomain = "one.example.com"\n'
        '[[links]]\nlabel = "b"\nserver = "8.8.8.8"\ndomain = "two.example.com"\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10")
    assert [e.action for e in plan.entry_points] == ["create", "create"]
    assert [e.tls_domain for e in plan.entry_points] == ["one.example.com", "two.example.com"]


def test_an_existing_entry_point_matches_by_host_port_and_domain(tmp_path: Path) -> None:
    config = (
        '[[links]]\nlabel = "a"\nserver = "8.8.8.8"\ndomain = "one.example.com"\n'
        '[[links]]\nlabel = "b"\nserver = "8.8.8.8"\ndomain = "two.example.com"\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(
        legacy,
        db_state(entry_points=[entry(7, "8.8.8.8", 443, "TWO.example.com")]),
        node_name="edge",
        node_ips=("8.8.8.8",),
        node_awg_ip="10.66.0.10",
    )
    assert [(e.action, e.db_id) for e in plan.entry_points] == [("create", None), ("exists", 7)]


def test_two_links_with_the_same_address_cannot_both_be_registered(tmp_path: Path) -> None:
    config = (
        '[[links]]\nlabel = "a"\nserver = "8.8.8.8"\ndomain = "one.example.com"\n'
        '[[links]]\nlabel = "b"\nserver = "8.8.8.8"\ndomain = "ONE.example.com"\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10")
    assert [e.action for e in plan.entry_points] == ["create", "unregistered"]
    assert "same server, port and TLS domain as link #1" in (plan.entry_points[1].reason or "")


def test_invalid_link_fields_are_reported_not_created(tmp_path: Path) -> None:
    config = (
        '[[links]]\nlabel = "bad domain"\nserver = "8.8.8.8"\ndomain = "nodot"\n'
        '[[links]]\nlabel = "bad host"\nserver = "bad host!"\ndomain = "ok.example.com"\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(
        legacy, node_name="edge", node_ips=("8.8.8.8", "bad host!"), node_awg_ip="10.66.0.10"
    )
    assert plan.entry_points[0].action == "unregistered"
    assert plan.entry_points[0].reason == "domain is not a valid hostname"
    assert plan.entry_points[1].action == "unregistered"
    assert any("bad host!" in b or "not a usable" in b for b in plan.blockers)


def test_link_labels_are_cleaned_and_defaulted(tmp_path: Path) -> None:
    config = (
        '[[links]]\nlabel = "' + "x" * 100 + '"\nserver = "8.8.8.8"\ndomain = "a.example.com"\n'
        '[[links]]\nlabel = "\\u202e"\nserver = "8.8.4.4"\ndomain = "a.example.com"\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy)
    assert len(plan.entry_points[0].label) == 64
    assert plan.entry_points[1].label == "link 2"
    assert any("label was clipped" in w for w in plan.warnings)


def test_config_without_links_warns_and_has_nothing_to_register(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, "[telemt]\nx = 1\n")
    plan = plan_of(legacy)
    assert plan.entry_points == ()
    assert any("no [[links]]" in w for w in plan.warnings)
    assert plan.notes.links_defaulted


# --- effective entry points -----------------------------------------------------------------


def test_effective_entry_points_merge_existing_and_planned_in_link_order() -> None:
    legacy = load_main()
    existing = [entry(1, "203.0.113.10", sort_order=10), entry(2, "9.9.9.9", sort_order=15)]
    plan = plan_import(
        legacy,
        DbState(
            nodes={"primary": DbNode(1, "primary", "new", "observe")},
            entry_points=tuple(existing),
        ),
        settings(),
        options(node_name="primary", node_ips=("203.0.113.20",)),
    )
    effective = plan.effective_entry_points()
    assert [(e.host, e.legacy_index) for e in effective] == [
        ("203.0.113.10", 0),  # existing, sort 10
        ("9.9.9.9", None),  # existing, not in the legacy links, sort 15
        ("203.0.113.20", 1),  # planned, sort 20
    ]


def test_hidden_and_removed_node_entry_points_are_not_effective() -> None:
    legacy = load_clean()
    plan = plan_of(
        legacy,
        db_state(
            entry_points=[
                entry(1, "203.0.113.10", in_links=False),
                entry(2, "203.0.113.20", node_status="removed"),
                entry(3, "198.51.100.10"),
            ]
        ),
    )
    assert [e.host for e in plan.effective_entry_points()] == ["198.51.100.10"]


def test_marked_entry_points_are_effective_last_like_the_users_get_them() -> None:
    legacy = load_clean()
    plan = plan_of(
        legacy,
        db_state(
            entry_points=[
                entry(1, "203.0.113.10", ru_blocked=True),  # sort 10, but marked
                entry(2, "203.0.113.20"),
                entry(3, "198.51.100.10", ru_blocked=True),
            ]
        ),
    )
    effective = plan.effective_entry_points()
    assert [e.host for e in effective] == ["203.0.113.20", "203.0.113.10", "198.51.100.10"]
    assert [e.ru_blocked for e in effective] == [False, True, True]


# --- misc -------------------------------------------------------------------------------------


def test_planning_is_deterministic_and_does_not_read_the_wall_clock() -> None:
    legacy = load_main()
    first = plan_of(legacy)
    second = plan_of(legacy)
    assert first.users == second.users
    assert first.entry_points == second.entry_points
    assert first.now == second.now == NOW


def test_fixed_clock_always_reads_the_same_instant() -> None:
    clock = fixed_clock(123)
    assert clock.now() == clock.now() == 123


def test_plan_notes_summarise_the_legacy_files(main_plan: ImportPlan) -> None:
    notes = main_plan.notes
    assert notes.meta_only == ("ghost",)
    assert "frank" in notes.telemt_only
    assert notes.users_with_limits == 2
    assert notes.users_with_sent_flags == 2  # bob and erin
    assert notes.orphans == {"user_expirations": ("zed",)}
    assert notes.log is not None
    assert notes.log_unknown_users == 1  # ghost
    assert notes.meta_unknown_keys == ("nickname",)


# --- more edge cases ----------------------------------------------------------------------------


def test_tabs_and_newlines_survive_in_notes_but_not_in_one_line_fields(tmp_path: Path) -> None:
    meta = (
        '{"users": {"alice": {"display_name": "Alice\\tA\\nB", "category": "a\\tb",'
        ' "notes": "line one\\r\\nline\\ttwo"}}}'
    )
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    target = item_of(plan_of(load_text(tmp_path, body, meta)), "alice").target
    assert target is not None
    assert target.display_name == "Alice A B"
    assert target.category == "a b"
    assert target.notes == "line one\r\nline\ttwo"


def test_an_overlong_category_is_clipped_with_a_warning(tmp_path: Path) -> None:
    meta = '{"users": {"alice": {"category": "' + "c" * 100 + '"}}}'
    body = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    plan = plan_of(load_text(tmp_path, body, meta))
    target = item_of(plan, "alice").target
    assert target is not None
    assert target.category == "c" * 64
    assert "category was clipped" in item_of(plan, "alice").warnings


def test_a_review_tag_that_is_already_there_is_not_added_twice(tmp_path: Path) -> None:
    meta = (
        '{"users": {"alice": {"category": "Проверить позже"},'
        ' "bob": {"category": "vip", "notes": "Нужно проверить оплату"}}}'
    )
    plan = plan_of(load_text(tmp_path, telemt_text({"alice": SECRET_A, "bob": SECRET_B}), meta))
    alice, bob = item_of(plan, "alice").target, item_of(plan, "bob").target
    assert alice is not None
    assert (alice.category, alice.notes) == ("Проверить позже", None)
    assert bob is not None
    assert (bob.category, bob.notes) == ("vip", "Нужно проверить оплату")


@pytest.mark.parametrize(
    ("moment", "ok"),
    [
        ("2000-01-01T20:59:00Z", True),  # 23:59 MSK on the first accepted day
        ("2100-12-31T20:59:00Z", True),
        ("1999-12-31T20:59:00Z", False),  # 23:59 MSK on the last day of 1999
        ("2101-01-01T20:59:00Z", False),
        ("0001-01-01T00:00:00Z", False),
        ("9999-12-31T23:59:59Z", False),  # not even parseable
    ],
)
def test_expiries_outside_the_supported_years_are_skipped(
    tmp_path: Path, moment: str, ok: bool
) -> None:
    plan = _one(tmp_path, telemt_text({"alice": SECRET_A}, {"alice": moment}))
    item = item_of(plan, "alice")
    assert (item.action is Action.CREATE) is ok
    if not ok:
        assert item.reasons
        assert item.reasons[0].startswith("expiry:")


def test_the_year_is_judged_in_moscow_time(tmp_path: Path) -> None:
    # 2100-12-31T22:00:00Z is already 2101-01-01 in Moscow
    plan = _one(tmp_path, telemt_text({"alice": SECRET_A}, {"alice": "2100-12-31T22:00:00Z"}))
    assert "year 2101 is outside 2000..2100" in item_of(plan, "alice").reasons[0]


def test_an_awg_address_that_a_node_already_holds_is_a_blocker(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "main"\nserver = "8.8.8.8"\ndomain = "a.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    for status in ("active", "removed"):  # a removed node keeps its address
        db = DbState(nodes={"old": DbNode(5, "old", status, "observe", "10.66.0.10")})
        plan = plan_of(
            legacy, db, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10"
        )
        assert plan.blockers == ("--node-awg-ip 10.66.0.10 is already used by node old",)
    free = DbState(nodes={"old": DbNode(5, "old", "active", "observe", "10.66.0.11")})
    ok = plan_of(legacy, free, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10")
    assert ok.blockers == ()


def test_the_port_of_a_link_is_checked_again_for_hand_built_input(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "main"\nserver = "8.8.8.8"\ndomain = "a.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    assert legacy.config is not None
    bad_link = replace(legacy.config.links[0], port=0)
    hand_built = replace(legacy, config=replace(legacy.config, links=(bad_link,)))
    plan = plan_of(hand_built, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10")
    assert plan.entry_points[0].action == "unregistered"
    assert plan.entry_points[0].reason == "port is invalid"
    assert plan.node is None


# --- review round: the dry-run must predict what create_node will refuse ---------------------


EDGE_LINK = '[[links]]\nlabel = "main"\nserver = "8.8.8.8"\ndomain = "a.example.com"\n'


@pytest.mark.parametrize(
    "awg",
    [
        "10.66.0.0",  # network address
        "10.66.0.255",  # broadcast address
        "10.66.0.1",  # the hub
        "10.66.0.200",  # the probe
    ],
)
def test_reserved_awg_addresses_are_blockers_in_the_dry_run(tmp_path: Path, awg: str) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, EDGE_LINK)
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip=awg)
    assert plan.blockers == (
        f"--node-awg-ip {awg} is the network, broadcast, hub or probe address of the AWG subnet",
    )


def test_an_ordinary_awg_address_is_not_reserved(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, EDGE_LINK)
    for awg in ("10.66.0.2", "10.66.0.199", "10.66.0.254"):
        plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip=awg)
        assert plan.blockers == ()


def test_the_reserved_address_check_is_skipped_for_a_node_that_exists(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, EDGE_LINK)
    db = DbState(nodes={"edge": DbNode(4, "edge", "active", "observe", "10.66.0.7")})
    plan = plan_of(legacy, db, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.1")
    assert plan.blockers == ()  # --node-awg-ip is not used for an existing node
    assert plan.node is not None
    assert plan.node.action == "reuse"


@pytest.mark.parametrize(("port", "what"), [(8443, "mirror"), (9091, "API"), (22, "SSH")])
def test_a_link_port_that_clashes_with_the_defaults_of_a_new_node_is_a_blocker(
    tmp_path: Path, port: int, what: str
) -> None:
    config = (
        f'[[links]]\nlabel = "main"\nserver = "8.8.8.8"\ndomain = "a.example.com"\nport = {port}\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10")
    assert len(plan.blockers) == 1
    assert f"link #1 uses port {port}" in plan.blockers[0]
    assert f"reserves for its {what} port" in plan.blockers[0]


def test_the_clash_check_only_looks_at_the_port_the_node_would_get(tmp_path: Path) -> None:
    # the first link to be registered decides the node's proxy port; a later one may use 8443
    config = (
        '[[links]]\nlabel = "a"\nserver = "8.8.8.8"\ndomain = "a.example.com"\n'
        '[[links]]\nlabel = "b"\nserver = "8.8.4.4"\ndomain = "a.example.com"\nport = 8443\n'
    )
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(
        legacy, node_name="edge", node_ips=("8.8.8.8", "8.8.4.4"), node_awg_ip="10.66.0.10"
    )
    assert plan.blockers == ()
    assert plan.node is not None
    assert plan.node.listen_port == 443


def test_the_clash_check_is_skipped_for_an_existing_node(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "a"\nserver = "8.8.8.8"\ndomain = "a.example.com"\nport = 8443\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    db = DbState(nodes={"edge": DbNode(4, "edge", "active", "observe", "10.66.0.7")})
    plan = plan_of(legacy, db, node_name="edge", node_ips=("8.8.8.8",))
    assert plan.blockers == ()


def test_the_node_port_defaults_are_the_ones_of_create_node() -> None:
    import inspect

    from mtpanel.domain.nodes import create_node
    from mtpanel.importer.plan import _NODE_PORT_DEFAULTS

    params = inspect.signature(create_node).parameters
    assert {
        params["mirror_listen_port"].default: "mirror",
        params["api_port"].default: "API",
        params["ssh_port"].default: "SSH",
    } == _NODE_PORT_DEFAULTS


def test_legacy_last_seen_times_are_counted_in_the_notes() -> None:
    plan = plan_of(load_main())
    legacy = load_main()
    expected = sum(1 for u in legacy.users if u.meta and u.meta.has_last_seen)
    assert expected >= 1
    assert plan.notes.users_with_last_seen == expected
