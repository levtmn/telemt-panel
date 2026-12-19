"""T16: the history import from the old telemt-trial service and the ``mtpanel trial`` CLI."""

from __future__ import annotations

import sqlite3
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from typer.testing import CliRunner

from mtpanel.cli import app
from mtpanel.db.models import AuditLog, Setting, Trial
from mtpanel.domain import trials
from mtpanel.domain.trials import RequestOutcome as R
from mtpanel.domain.trials import VerifyOutcome as V
from tests.unit.test_domain_support import make_plan, make_user
from tests.unit.trial_support import (
    BOX,
    NOW,
    ask,
    code_mails,
    managed_node,
    trial_settings,
    verify,
)

PEPPER = b"fake-pepper-0123456789-not-real"
OLD = "old.person@example.com"
ENDED = "ended.person@example.com"
PAID = "paid.person@example.com"
GONE = "gone.person@example.com"


def legacy_hash(address: str) -> str:
    return trials.legacy_email_hash(PEPPER, address)


def make_legacy_db(path: Path) -> Path:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE trials (email_hash TEXT PRIMARY KEY, email TEXT, username TEXT,
            created INTEGER, expires INTEGER, ended_mail_sent INTEGER DEFAULT 0,
            converted INTEGER DEFAULT 0, deleted INTEGER DEFAULT 0);
        CREATE TABLE otp (email_hash TEXT, code_hash TEXT, expires INTEGER, attempts INTEGER);
        CREATE TABLE sends (email_hash TEXT, at INTEGER);
        """
    )
    rows = [
        (legacy_hash(OLD), OLD, "tr_old_1a2b", NOW - 100 * 86400, NOW - 99 * 86400, 0, 0, 0),
        (legacy_hash(ENDED), ENDED, "tr_ended_3c4d", NOW - 50 * 86400, NOW - 49 * 86400, 1, 0, 0),
        (legacy_hash(PAID), PAID, "tr_paid_5e6f", NOW - 40 * 86400, NOW - 39 * 86400, 1, 1, 0),
        (legacy_hash(GONE), None, "tr_gone_7a8b", NOW - 30 * 86400, NOW - 29 * 86400, 1, 0, 1),
        ("", None, "bad", 1, 2, 0, 0, 0),  # unusable
    ]
    conn.executemany("INSERT INTO trials VALUES (?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()
    return path


@pytest.fixture
def legacy_db(tmp_path: Path) -> Path:
    return make_legacy_db(tmp_path / "legacy.db")


async def run_import(
    session: AsyncSession, db: Path, *, apply: bool, pepper: bytes | None = PEPPER
) -> trials.ImportReport:
    rows = trials.read_legacy_rows(db)
    return await trials.import_legacy(session, rows, box=BOX, pepper=pepper, now=NOW, apply=apply)


async def test_a_dry_run_writes_nothing_and_counts(session: AsyncSession, legacy_db: Path) -> None:
    report = await run_import(session, legacy_db, apply=False)
    assert (report.rows, report.new, report.already, report.skipped) == (5, 4, 0, 1)
    assert (report.with_email, report.converted, report.deleted) == (2, 1, 1)
    assert report.applied is False
    assert await session.scalar(select(func.count()).select_from(Trial)) == 0
    assert await session.scalar(select(func.count()).select_from(Setting)) == 0
    assert await session.scalar(select(func.count()).select_from(AuditLog)) == 0


async def test_apply_imports_the_rows_with_both_hashes_and_seals_the_pepper(
    session: AsyncSession, legacy_db: Path
) -> None:
    plan = await make_plan(session)
    user = await make_user(session, plan, "tr_old_1a2b", expires_on=date(2026, 12, 1))
    report = await run_import(session, legacy_db, apply=True)
    assert (report.new, report.linked_users, report.applied) == (4, 1, True)
    rows = {t.legacy_hash: t for t in (await session.scalars(select(Trial))).all()}
    assert len(rows) == 4
    old = rows[legacy_hash(OLD)]
    assert old.source == "legacy"
    assert old.email == OLD  # kept while unpaid and not deleted
    assert old.email_hash == trials.email_hash(BOX, OLD)  # the panel's own hash too
    assert old.user_id == user.id  # linked by user name
    assert (old.created_at, old.expires_at) == (NOW - 100 * 86400, NOW - 99 * 86400)
    ended = rows[legacy_hash(ENDED)]
    assert ended.ended_mail_at == ended.expires_at
    paid = rows[legacy_hash(PAID)]
    assert (paid.email, paid.email_hash, paid.converted_at) == (None, None, paid.expires_at)
    gone = rows[legacy_hash(GONE)]
    assert (gone.email, gone.deleted_at) == (None, gone.expires_at)
    # the pepper is stored sealed, never in the clear
    setting = await session.get(Setting, trials.LEGACY_PEPPER_KEY)
    assert setting is not None
    assert setting.value_json is None
    assert setting.value_enc is not None
    assert PEPPER not in setting.value_enc
    assert await trials.load_legacy_pepper(session, BOX) == PEPPER
    assert await trials.load_legacy_pepper(session, None) is None
    audit = "\n".join(
        f"{a.summary}{a.diff_json}" for a in (await session.scalars(select(AuditLog))).all()
    )
    assert PEPPER.decode() not in audit
    assert OLD not in audit


async def test_the_import_can_be_repeated(session: AsyncSession, legacy_db: Path) -> None:
    await run_import(session, legacy_db, apply=True)
    again = await run_import(session, legacy_db, apply=True)
    assert (again.new, again.already) == (0, 4)
    assert await session.scalar(select(func.count()).select_from(Trial)) == 4


async def test_a_legacy_address_never_gets_a_second_trial(
    session: AsyncSession, legacy_db: Path, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    await run_import(session, legacy_db, apply=True)
    # an address whose plain e-mail was NOT kept (paid, deleted): only the legacy hash knows it
    for address, now in ((PAID, NOW), (GONE.upper(), NOW + 100), (OLD, NOW + 200)):
        assert (await ask(session, settings, now, address)).outcome is R.QUIET
        assert (await verify(session, settings, now + 1, "123456", address)).outcome is V.EXISTS
    assert await code_mails(session) == []
    # a new address is unaffected
    assert (await ask(session, settings, NOW + 300, "new@example.com")).outcome is R.SENT


async def test_without_the_pepper_only_the_panel_hash_blocks(
    session: AsyncSession, legacy_db: Path, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    await run_import(session, legacy_db, apply=True, pepper=None)
    assert await session.get(Setting, trials.LEGACY_PEPPER_KEY) is None
    # OLD still had its e-mail: the panel hash exists; PAID did not: nothing can match it
    assert (await ask(session, settings, NOW, OLD)).outcome is R.QUIET
    assert (await ask(session, settings, NOW + 100, PAID)).outcome is R.SENT


async def test_a_legacy_row_does_not_count_against_the_daily_quota(
    session: AsyncSession, legacy_db: Path, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path, trials_per_day=1)
    await managed_node(session)
    await run_import(session, legacy_db, apply=True)
    assert await trials._trials_last_24h(session, NOW) == 0
    assert (await ask(session, settings, NOW, "fresh@example.com")).outcome is R.SENT


def test_an_unusable_legacy_file_is_reported_without_its_content(tmp_path: Path) -> None:
    missing = tmp_path / "nothing.db"
    with pytest.raises(trials.TrialConfigError) as info:
        trials.read_legacy_rows(missing)
    assert str(missing) not in str(info.value)
    garbage = tmp_path / "garbage.db"
    garbage.write_bytes(b"this is not sqlite " * 50)
    with pytest.raises(trials.TrialConfigError):
        trials.read_legacy_rows(garbage)
    other = tmp_path / "other.db"
    conn = sqlite3.connect(other)
    conn.execute("CREATE TABLE trials (x TEXT)")
    conn.commit()
    conn.close()
    with pytest.raises(trials.TrialConfigError, match="no column"):
        trials.read_legacy_rows(other)


# --- the CLI ----------------------------------------------------------------------------------

CONFIG = """
env = "dev"
[trial]
enabled = true
disposable_domains_file = "{listing}"
"""


@pytest.fixture
def cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    listing = tmp_path / "disposable.txt"
    listing.write_text("mailinator.com\n")
    config = tmp_path / "mtpanel.toml"
    config.write_text(
        CONFIG.format(listing=listing) + f'[paths]\nstate_dir = "{migrated_db_path.parent}"\n'
    )
    key = tmp_path / "master.key"
    key.write_bytes(bytes(range(32)))
    key.chmod(0o600)
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    return migrated_db_path


def invoke(*args: str, stdin: str | None = None) -> tuple[int, str]:
    result = CliRunner().invoke(app, ["trial", *args], input=stdin)
    return result.exit_code, result.output


def test_cli_dry_run_then_apply(cli_env: Path, legacy_db: Path) -> None:
    code, out = invoke(
        "import-legacy", "--db", str(legacy_db), "--pepper-stdin", stdin=PEPPER.decode() + "\n"
    )
    assert code == 0, out
    assert "dry run" in out
    assert "new: 4" in out
    assert PEPPER.decode() not in out
    assert OLD not in out
    assert _count(cli_env, "trials") == 0

    code, out = invoke(
        "import-legacy",
        "--db",
        str(legacy_db),
        "--pepper-stdin",
        "--apply",
        stdin=PEPPER.decode() + "\n",
    )
    assert code == 0, out
    assert out.startswith("applied")
    assert PEPPER.decode() not in out
    assert OLD not in out
    assert _count(cli_env, "trials") == 4
    raw = sqlite3.connect(cli_env)
    try:
        blob = raw.execute(
            "SELECT value_enc FROM settings WHERE key='trial.legacy_pepper'"
        ).fetchone()[0]
    finally:
        raw.close()
    assert PEPPER not in blob


def _count(db: Path, table: str) -> int:
    conn = sqlite3.connect(db)
    try:
        return int(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
    finally:
        conn.close()


def test_cli_refuses_a_missing_pepper_a_terminal_free_empty_stdin_and_a_bad_file(
    cli_env: Path, legacy_db: Path, tmp_path: Path
) -> None:
    code, out = invoke("import-legacy", "--db", str(legacy_db), "--pepper-stdin", stdin="")
    assert code == 2
    assert "no pepper" in out
    code, out = invoke("import-legacy", "--db", str(tmp_path / "nope.db"))
    assert code == 1
    assert "legacy database" in out
    # without --pepper-stdin the import still works (hashes stored, nothing to match them with)
    code, out = invoke("import-legacy", "--db", str(legacy_db))
    assert code == 0
    assert "no pepper given" in out


def test_cli_serve_refuses_to_start_without_the_disposable_list(
    cli_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "bad.toml"
    config.write_text(
        CONFIG.format(listing=tmp_path / "missing.txt")
        + f'[paths]\nstate_dir = "{cli_env.parent}"\n'
    )
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    code, out = invoke("serve")
    assert code == 1
    assert "cannot start" in out
    assert "disposable" in out


DISABLED_CONFIG = """
env = "dev"
[trial]
enabled = false
disposable_domains_file = "{listing}"
"""


def test_cli_serve_exits_0_without_listening_while_trials_are_disabled(
    cli_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An enabled unit must not take the port of the old telemt-trial service (and, with
    ``Restart=on-failure``, not restart-loop either): status 0, one log line, no listener.
    Not even the disposable list, the master key or the schema are needed."""
    import uvicorn

    started: list[object] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: started.append((a, k)))
    config = tmp_path / "off.toml"
    config.write_text(
        DISABLED_CONFIG.format(listing=tmp_path / "missing.txt")
        + f'[paths]\nstate_dir = "{cli_env.parent}"\n'
    )
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    code, out = invoke("serve")
    assert code == 0, out
    assert started == []
    lines = [line for line in out.splitlines() if "trials are disabled" in line]
    assert len(lines) == 1
    assert "trials are disabled ([trial] enabled = false); not listening" in lines[0]
    assert "cannot start" not in out


def test_cli_serve_starts_the_listener_when_trials_are_enabled(
    cli_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvicorn

    started: list[dict[str, object]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **k: started.append(k))
    code, out = invoke("serve")
    assert code == 0, out
    assert len(started) == 1
    assert started[0]["proxy_headers"] is False
    assert "trials are disabled" not in out
