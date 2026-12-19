"""T16: the old service's canonical e-mail, the time columns of the old database, skip reasons."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Notification, Trial, User
from mtpanel.domain import trials
from mtpanel.domain.trials import RequestOutcome as R
from mtpanel.domain.trials import VerifyOutcome as V
from tests.unit.test_domain_support import make_plan, make_user
from tests.unit.test_trials_legacy import cli_env, invoke  # noqa: F401
from tests.unit.trial_support import (
    BOX,
    NOW,
    ask,
    code_mails,
    code_of,
    managed_node,
    trial_settings,
    verify,
)

PEPPER = b"fake-pepper-0123456789-not-real"


def old_service_hash(pepper: bytes, canonical: str) -> str:
    """The old service's hash, written out here independently of the code under test."""
    return hmac.new(pepper, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


# --- the canonical form -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("typed", "canonical"),
    [
        ("name@example.com", "name@example.com"),
        ("  Name@Example.COM ", "name@example.com"),
        ("name+news@example.com", "name@example.com"),
        ("Name+a+b@example.com", "name@example.com"),
        # dots stay outside gmail
        ("first.last@example.com", "first.last@example.com"),
        ("first.last+tag@example.com", "first.last@example.com"),
        # gmail and googlemail: no dots in the local part, the domain gmail.com
        ("n.a.m.e@gmail.com", "name@gmail.com"),
        ("name+x@gmail.com", "name@gmail.com"),
        ("n.ame@googlemail.com", "name@gmail.com"),
        ("N.Ame+Spam@GoogleMail.com", "name@gmail.com"),
        ("name@googlemail.com", "name@gmail.com"),
        # only exactly those domains
        ("n.ame@gmail.com.example.org", "n.ame@gmail.com.example.org"),
        ("n.ame@mail.gmail.com", "n.ame@mail.gmail.com"),
        ("n.ame@notgmail.com", "n.ame@notgmail.com"),
        # a local part that would become empty is kept as it is
        ("+tag@example.com", "+tag@example.com"),
        ("..@gmail.com", "..@gmail.com"),
        # the canonical form is idempotent
        ("name@gmail.com", "name@gmail.com"),
    ],
)
def test_the_canonical_form_is_the_old_services_normalisation(typed: str, canonical: str) -> None:
    assert trials.canonical_email(typed) == canonical
    assert trials.canonical_email(canonical) == canonical


@pytest.mark.parametrize("bad", [None, 5, "", "   ", "no-at-sign", "a@b", "a b@example.com"])
def test_a_non_address_has_no_canonical_form(bad: object) -> None:
    assert trials.canonical_email(bad) is None
    assert trials.typed_email(bad) is None


def test_the_typed_form_only_strips_and_lowers() -> None:
    assert trials.typed_email("  N.Ame+X@Googlemail.com ") == "n.ame+x@googlemail.com"


def test_the_legacy_hash_is_hmac_sha256_of_the_canonical_form_with_the_pepper_bytes() -> None:
    canonical = trials.canonical_email("N.ame+x@googlemail.com")
    assert canonical == "name@gmail.com"
    assert trials.legacy_email_hash(PEPPER, canonical) == old_service_hash(PEPPER, "name@gmail.com")
    assert len(trials.legacy_email_hash(PEPPER, canonical)) == 64


# --- one trial per canonical address; mail goes to the address as typed -----------------------


async def test_variants_of_one_mailbox_share_one_trial_and_mail_goes_to_the_typed_address(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    typed = "N.Ame+vpn@GMail.com"
    assert (await ask(session, settings, NOW, typed)).outcome is R.SENT
    (mail,) = await code_mails(session)
    assert mail.recipient == "n.ame+vpn@gmail.com"  # as typed (lower case), not "name@gmail.com"
    result = await verify(session, settings, NOW + 5, code_of(mail), typed)
    assert result.outcome is V.OK
    user = await session.get(User, result.user_id)
    assert user is not None
    assert user.email == "n.ame+vpn@gmail.com"
    (trial,) = (await session.scalars(select(Trial))).all()
    assert trial.email == "n.ame+vpn@gmail.com"
    assert trial.email_hash == trials.email_hash(BOX, "name@gmail.com")
    welcome = await session.scalar(
        select(Notification).where(Notification.template_key == "user.welcome")
    )
    assert welcome is not None
    assert welcome.recipient == "n.ame+vpn@gmail.com"

    # every spelling of the same mailbox is the same person
    for later, address in enumerate(
        ("name@gmail.com", "n.a.m.e@googlemail.com", "name+other@gmail.com"), start=1
    ):
        outcome = (await ask(session, settings, NOW + 3700 * later, address)).outcome
        assert outcome is R.QUIET, address
    assert len(await code_mails(session)) == 1  # nothing more was mailed
    assert (
        await verify(session, settings, NOW + 20000, "123456", "name@gmail.com")
    ).outcome is V.EXISTS
    assert await session.scalar(select(func.count()).select_from(Trial)) == 1


async def test_tagged_addresses_of_other_providers_share_one_trial_too(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    assert (await ask(session, settings, NOW, "ivan+a@example.com")).outcome is R.SENT
    code = code_of((await code_mails(session))[0])
    assert (await verify(session, settings, NOW + 1, code, "ivan+a@example.com")).outcome is V.OK
    assert (await ask(session, settings, NOW + 300, "ivan@example.com")).outcome is R.QUIET
    # dots are significant outside gmail
    assert (await ask(session, settings, NOW + 600, "i.van@example.com")).outcome is R.SENT


async def test_an_existing_user_blocks_the_canonical_variants_of_its_address(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    plan = await make_plan(session)
    await make_user(
        session, plan, "anna", email="Anna.K+vpn@gmail.com", expires_on=date(2026, 12, 1)
    )
    assert (await ask(session, settings, NOW, "annak@googlemail.com")).outcome is R.QUIET
    assert await code_mails(session) == []
    # an unrelated address of the same provider is not blocked
    assert (await ask(session, settings, NOW + 300, "annakk@gmail.com")).outcome is R.SENT


async def test_a_user_with_a_percent_or_underscore_domain_does_not_widen_the_match(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    plan = await make_plan(session)
    await make_user(session, plan, "bob", email="bob@ex_mple.com", expires_on=date(2026, 12, 1))
    assert (await ask(session, settings, NOW, "bob@example.com")).outcome is R.SENT


# --- the time columns of the old database -----------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1_790_000_000, 1_790_000_000),
        ("1790000000", 1_790_000_000),
        (1_790_000_000.0, 1_790_000_000),
        ("2026-11-16T12:07:38Z", 1_794_830_858),
        ("2026-11-16T12:07:38z", 1_794_830_858),
        ("2026-11-16T15:07:38+03:00", 1_794_830_858),
        ("2026-11-16T12:07:38.250Z", 1_794_830_858),
        ("2026-11-16T12:07:38", 1_794_830_858),  # no zone: UTC
        ("2026-11-16 12:07:38", 1_794_830_858),
        ("  2026-11-16T12:07:38Z ", 1_794_830_858),
        ("2026-11-16", 1_794_787_200),
    ],
)
def test_both_time_forms_are_read(value: object, expected: int) -> None:
    assert trials.parse_legacy_time(value) == expected


@pytest.mark.parametrize(
    "value",
    [None, "", "   ", "yesterday", "2026-13-45T00:00:00Z", True, 0, 5, -1, 10**15, "NaN", b"x", []],
)
def test_an_unusable_time_is_none(value: object) -> None:
    assert trials.parse_legacy_time(value) is None


# --- the dry run of the old database ----------------------------------------------------------

CREATED = 1_794_000_000  # an integer, as in the old database


def make_old_db(path: Path, rows: list[tuple[object, ...]]) -> Path:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE trials (email_hash TEXT PRIMARY KEY, email TEXT, username TEXT,
            created INTEGER, expires TEXT, ended_mail_sent INTEGER DEFAULT 0,
            converted INTEGER DEFAULT 0, deleted INTEGER DEFAULT 0);
        """
    )
    conn.executemany("INSERT INTO trials VALUES (?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()
    return path


def h(address: str) -> str:
    return old_service_hash(PEPPER, trials.canonical_email(address) or address)


async def run_import(
    session: AsyncSession, db: Path, *, apply: bool, pepper: bytes | None = PEPPER
) -> trials.ImportReport:
    rows = trials.read_legacy_rows(db)
    return await trials.import_legacy(session, rows, box=BOX, pepper=pepper, now=NOW, apply=apply)


@pytest.fixture
def real_shape_db(tmp_path: Path) -> Path:
    """What the real database looked like: 4 deleted rows without an address, 1 expired unpaid
    row with its address; `created` an integer, `expires` RFC 3339 text."""
    rows: list[tuple[object, ...]] = [
        (
            h(f"gone{i}@example.com"),
            None,
            f"tr_gone{i}_a1b2",
            CREATED + i,
            "2026-11-16T12:07:38Z",
            1,
            0,
            1,
        )
        for i in range(4)
    ]
    rows.append(
        (h("Ivan.Petrov+x@Example.com"), "Ivan.Petrov+x@Example.com", "tr_ivanpetrov_c3d4",
         CREATED, "2026-11-16T12:07:38Z", 1, 0, 0)
    )  # fmt: skip
    return make_old_db(tmp_path / "old.sqlite", rows)


async def test_the_real_shape_imports_5_rows_and_skips_none(
    session: AsyncSession, real_shape_db: Path
) -> None:
    dry = await run_import(session, real_shape_db, apply=False)
    assert (dry.rows, dry.new, dry.skipped, dry.skip_reasons) == (5, 5, 0, {})
    assert (dry.with_email, dry.deleted, dry.converted) == (1, 4, 0)
    assert dry.applied is False
    assert await session.scalar(select(func.count()).select_from(Trial)) == 0
    done = await run_import(session, real_shape_db, apply=True)
    assert (done.rows, done.new, done.skipped) == (5, 5, 0)
    rows = (await session.scalars(select(Trial).order_by(Trial.id))).all()
    assert len(rows) == 5
    expires = 1_794_830_858
    assert {t.expires_at for t in rows} == {expires}
    assert sorted(t.created_at for t in rows) == sorted([CREATED + i for i in range(4)] + [CREATED])
    kept = next(t for t in rows if t.email is not None)
    assert kept.email == "ivan.petrov+x@example.com"  # as the row had it (lower case)
    assert kept.email_hash == trials.email_hash(BOX, "ivan.petrov@example.com")
    assert kept.legacy_hash == h("ivan.petrov@example.com")


async def test_a_row_that_still_has_its_address_matches_the_old_hash(
    session: AsyncSession, real_shape_db: Path
) -> None:
    report = await run_import(session, real_shape_db, apply=False)
    # the one row with an address: its stored hash is the canonical hash with the pepper
    assert (report.hash_matched, report.hash_mismatched) == (1, 0)
    wrong = await run_import(session, real_shape_db, apply=False, pepper=b"another-fake-pepper-xx")
    assert (wrong.hash_matched, wrong.hash_mismatched) == (0, 1)
    none = await run_import(session, real_shape_db, apply=False, pepper=None)
    assert (none.hash_matched, none.hash_mismatched) == (0, 0)


async def test_an_imported_address_in_any_spelling_gets_no_second_trial(
    session: AsyncSession, real_shape_db: Path, tmp_path: Path
) -> None:
    await run_import(session, real_shape_db, apply=True)
    settings = trial_settings(tmp_path)
    await managed_node(session)
    # found by the panel's own hash of the canonical form ...
    asked = ("ivan.petrov@example.com", "IVAN.PETROV+new@example.com")
    for step, address in enumerate(asked):
        assert (await ask(session, settings, NOW + 600 * step, address)).outcome is R.QUIET
    # ... and a deleted row (no address, only the old hash) matches through the stored pepper
    assert (await ask(session, settings, NOW + 3000, "Gone1+z@example.com")).outcome is R.QUIET
    assert await code_mails(session) == []


async def test_every_skipped_row_is_counted_with_its_reason_and_no_address(
    session: AsyncSession, tmp_path: Path
) -> None:
    rows: list[tuple[object, ...]] = [
        (h("ok@example.com"), "ok@example.com", "tr_ok", CREATED, "2026-11-16T12:07:38Z", 0, 0, 0),
        ("", None, "tr_nohash", CREATED, "2026-11-16T12:07:38Z", 0, 0, 0),
        ("  ", "x@example.com", "tr_blank", CREATED, "2026-11-16T12:07:38Z", 0, 0, 0),
        ("hash-bad-created", None, "tr_c", "not a time", "2026-11-16T12:07:38Z", 0, 0, 0),
        ("hash-null-created", None, "tr_d", None, "2026-11-16T12:07:38Z", 0, 0, 0),
        ("hash-bad-expires", None, "tr_e", CREATED, "someday", 0, 0, 0),
        ("hash-empty-expires", None, "tr_f", CREATED, "", 0, 0, 0),
        # created + expires both unusable: counted once, under the first reason
        ("hash-both-bad", None, "tr_g", "x", "y", 0, 0, 0),
    ]
    db = make_old_db(tmp_path / "skips.sqlite", rows)
    report = await run_import(session, db, apply=False)
    assert (report.rows, report.new, report.skipped) == (8, 1, 7)
    assert report.skip_reasons == {
        trials.SKIP_NO_HASH: 2,
        trials.SKIP_BAD_CREATED: 3,
        trials.SKIP_BAD_EXPIRES: 2,
    }
    assert sum(report.skip_reasons.values()) == report.skipped
    assert "example.com" not in repr(report)


async def test_flag_columns_may_hold_a_time(session: AsyncSession, tmp_path: Path) -> None:
    conn = sqlite3.connect(tmp_path / "flags.sqlite")
    conn.execute(
        "CREATE TABLE trials (email_hash TEXT, email TEXT, username TEXT, created INTEGER, "
        "expires TEXT, ended_mail_sent TEXT, converted TEXT, deleted TEXT)"
    )
    conn.execute(
        "INSERT INTO trials VALUES (?,?,?,?,?,?,?,?)",
        (h("a@example.com"), "a@example.com", "tr_a", CREATED, "2026-11-16T12:07:38Z",
         "2026-11-17T00:00:00Z", "0", "false"),
    )  # fmt: skip
    conn.commit()
    conn.close()
    report = await run_import(session, tmp_path / "flags.sqlite", apply=True)
    (row,) = (await session.scalars(select(Trial))).all()
    assert (report.new, report.skipped) == (1, 0)
    assert row.ended_mail_at == row.expires_at
    assert row.converted_at is None
    assert row.deleted_at is None
    assert row.email == "a@example.com"


def test_the_cli_dry_run_reports_the_real_shape_and_the_skip_reasons_without_addresses(
    cli_env: Path,  # noqa: F811
    tmp_path: Path,
) -> None:
    rows: list[tuple[object, ...]] = [
        (h("a@example.com"), "a@example.com", "tr_a", CREATED, "2026-11-16T12:07:38Z", 1, 0, 0),
        (h("b@example.com"), None, "tr_b", CREATED, "2026-11-16T12:07:38Z", 1, 0, 1),
        ("", None, "tr_c", CREATED, "2026-11-16T12:07:38Z", 0, 0, 0),
        ("hash-d", None, "tr_d", CREATED, "never", 0, 0, 0),
    ]
    db = make_old_db(tmp_path / "cli.sqlite", rows)
    code, out = invoke(
        "import-legacy", "--db", str(db), "--pepper-stdin", stdin=PEPPER.decode() + "\n"
    )
    assert code == 0, out
    assert "dry run" in out
    assert "4 rows in the old database" in out
    assert "new: 2 (with an address: 1)" in out
    assert "skipped (unusable): 2" in out
    assert f"skipped, {trials.SKIP_NO_HASH}: 1" in out
    assert f"skipped, {trials.SKIP_BAD_EXPIRES}: 1" in out
    assert "1 match the stored hash, 0 do not" in out
    assert "example.com" not in out
    assert PEPPER.decode() not in out
